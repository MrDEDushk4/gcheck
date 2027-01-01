#include "qr_report.hpp"
#include "repo_config.hpp"
#include "win_raii.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <locale>
#include <sstream>
#include <string>
#include <vector>

namespace gmc {

namespace {

// =========================================================================
// 1. RFC 1951 deflate-raw (LZ77 + Fixed Huffman, без внешних библиотек)
// =========================================================================

struct BitWriter {
    std::vector<uint8_t> out;
    uint32_t acc = 0;
    int bits = 0;

    void WriteLsb(uint32_t val, int count) {
        acc |= (val << bits);
        bits += count;
        while (bits >= 8) {
            out.push_back(static_cast<uint8_t>(acc & 0xFFu));
            acc >>= 8;
            bits -= 8;
        }
    }

    void WriteMsb(uint32_t val, int count) {
        for (int i = count - 1; i >= 0; --i) {
            WriteLsb((val >> i) & 1u, 1);
        }
    }

    void AlignByte() {
        if (bits > 0) {
            out.push_back(static_cast<uint8_t>(acc & 0xFFu));
            acc = 0;
            bits = 0;
        }
    }

    void Finish() { AlignByte(); }
};

void WriteFixedLitLen(BitWriter& bw, int sym) {
    if (sym <= 143) {
        bw.WriteMsb(static_cast<uint32_t>(0x30 + sym), 8);
    } else if (sym <= 255) {
        bw.WriteMsb(static_cast<uint32_t>(0x190 + (sym - 144)), 9);
    } else if (sym <= 279) {
        bw.WriteMsb(static_cast<uint32_t>(sym - 256), 7);
    } else {
        bw.WriteMsb(static_cast<uint32_t>(0xC0 + (sym - 280)), 8);
    }
}

void WriteLengthCode(BitWriter& bw, int len) {
    static constexpr int kBase[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static constexpr int kExtra[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    if (len == 258) {
        WriteFixedLitLen(bw, 285);
        return;
    }
    int idx = 0;
    for (int i = 0; i < 28; ++i) {
        if (len >= kBase[i] && len < kBase[i + 1]) {
            idx = i;
            break;
        }
    }
    WriteFixedLitLen(bw, 257 + idx);
    if (kExtra[idx] > 0) {
        bw.WriteLsb(static_cast<uint32_t>(len - kBase[idx]), kExtra[idx]);
    }
}

void WriteDistCode(BitWriter& bw, int dist) {
    static constexpr int kBase[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
    };
    static constexpr int kExtra[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };
    int idx = 29;
    for (int i = 0; i < 29; ++i) {
        if (dist >= kBase[i] && dist < kBase[i + 1]) {
            idx = i;
            break;
        }
    }
    bw.WriteMsb(static_cast<uint32_t>(idx), 5);
    if (kExtra[idx] > 0) {
        bw.WriteLsb(static_cast<uint32_t>(dist - kBase[idx]), kExtra[idx]);
    }
}

std::vector<uint8_t> DeflateStoredFallback(const std::vector<uint8_t>& input) {
    std::vector<uint8_t> out;
    size_t pos = 0;
    do {
        size_t chunk = std::min<size_t>(65535, input.size() - pos);
        bool finalBlock = (pos + chunk == input.size());
        out.push_back(finalBlock ? 0x01u : 0x00u);
        uint16_t len = static_cast<uint16_t>(chunk);
        uint16_t nlen = static_cast<uint16_t>(~len);
        out.push_back(static_cast<uint8_t>(len & 0xFFu));
        out.push_back(static_cast<uint8_t>(len >> 8));
        out.push_back(static_cast<uint8_t>(nlen & 0xFFu));
        out.push_back(static_cast<uint8_t>(nlen >> 8));
        out.insert(out.end(), input.begin() + static_cast<std::ptrdiff_t>(pos),
                   input.begin() + static_cast<std::ptrdiff_t>(pos + chunk));
        pos += chunk;
    } while (pos < input.size());
    return out;
}

uint32_t Hash3(const uint8_t* p) {
    uint32_t v = (static_cast<uint32_t>(p[0]) << 16) |
                 (static_cast<uint32_t>(p[1]) << 8) |
                 static_cast<uint32_t>(p[2]);
    return (v * 2654435761u) >> 17; // 15-bit hash (32768 buckets)
}

} // namespace

std::vector<uint8_t> DeflateRaw(const std::vector<uint8_t>& input) {
    BitWriter bw;
    bw.out.reserve(input.size() + 16);
    bw.WriteLsb(1u, 1); // BFINAL = 1
    bw.WriteLsb(1u, 2); // BTYPE = 01 (Fixed Huffman)

    constexpr int kHashSize = 32768;
    constexpr int kWindow = 32768;
    constexpr int kMaxChain = 32;
    std::vector<int> head(kHashSize, -1);
    std::vector<int> prev(input.size(), -1);

    const size_t n = input.size();
    size_t pos = 0;
    while (pos < n) {
        int bestLen = 0;
        int bestDist = 0;
        if (pos + 3 <= n) {
            uint32_t h = Hash3(&input[pos]);
            int cand = head[h];
            prev[pos] = cand;
            head[h] = static_cast<int>(pos);

            int steps = 0;
            while (cand >= 0 && steps < kMaxChain) {
                int dist = static_cast<int>(pos) - cand;
                if (dist > kWindow || dist <= 0) break;
                int maxLen = static_cast<int>(std::min<size_t>(258, n - pos));
                int len = 0;
                while (len < maxLen && input[static_cast<size_t>(cand + len)] == input[pos + static_cast<size_t>(len)]) {
                    ++len;
                }
                if (len >= 3 && len > bestLen) {
                    bestLen = len;
                    bestDist = dist;
                    if (len == 258) break;
                }
                cand = prev[static_cast<size_t>(cand)];
                ++steps;
            }
        }

        if (bestLen >= 3) {
            WriteLengthCode(bw, bestLen);
            WriteDistCode(bw, bestDist);
            // Индексируем пропущенные позиции в хэш-цепочке для лучшего сжатия
            for (int k = 1; k < bestLen; ++k) {
                size_t p = pos + static_cast<size_t>(k);
                if (p + 3 <= n) {
                    uint32_t h = Hash3(&input[p]);
                    prev[p] = head[h];
                    head[h] = static_cast<int>(p);
                }
            }
            pos += static_cast<size_t>(bestLen);
        } else {
            WriteFixedLitLen(bw, input[pos]);
            ++pos;
        }
    }

    WriteFixedLitLen(bw, 256); // End of block
    bw.Finish();

    if (bw.out.size() > input.size() + 5) {
        return DeflateStoredFallback(input);
    }
    return bw.out;
}

std::string Base64UrlEncode(const std::vector<uint8_t>& data) {
    static constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= data.size()) {
        uint32_t n = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(kAlphabet[(n >> 18) & 63]);
        out.push_back(kAlphabet[(n >> 12) & 63]);
        out.push_back(kAlphabet[(n >> 6) & 63]);
        out.push_back(kAlphabet[n & 63]);
        i += 3;
    }
    if (i < data.size()) {
        uint32_t n = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < data.size()) n |= static_cast<uint32_t>(data[i + 1]) << 8;
        out.push_back(kAlphabet[(n >> 18) & 63]);
        out.push_back(kAlphabet[(n >> 12) & 63]);
        if (i + 1 < data.size()) {
            out.push_back(kAlphabet[(n >> 6) & 63]);
        }
    }
    return out;
}

// =========================================================================
// 2. ISO/IEC 18004 QR Code (Byte mode, Versions 1..40, ECC L / M)
// =========================================================================

namespace {

// Таблицы ISO/IEC 18004 (индекс 0 не используется, 1..40 = версии QR)
constexpr int kEcPerBlockL[41] = {
    -1, 7,10,15,20,26,18,20,24,30,18,20,24,26,30,22,24,28,30,28,28,
        28,28,30,30,26,28,30,30,30,30,30,30,30,30,30,30,30,30,30,30
};
constexpr int kBlocksL[41] = {
    -1, 1,1,1,1,1,2,2,2,2,4,4,4,4,4,6,6,6,6,7,8,
        8,9,9,10,12,12,12,13,14,15,16,17,18,19,19,20,21,22,24,25
};
constexpr int kEcPerBlockM[41] = {
    -1, 10,16,26,18,24,16,18,22,22,26,30,22,22,24,24,28,28,26,26,26,
        26,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28
};
constexpr int kBlocksM[41] = {
    -1, 1,1,1,2,2,4,4,4,5,5,5,8,9,9,10,10,11,13,14,16,
        17,17,18,20,21,23,25,26,28,29,31,33,35,37,38,40,43,45,47,49
};

int NumRawDataModules(int ver) {
    int result = (16 * ver + 128) * ver + 64;
    if (ver >= 2) {
        int numAlign = ver / 7 + 2;
        result -= (25 * numAlign - 10) * numAlign - 55;
        if (ver >= 7) result -= 36;
    }
    return result;
}

int NumDataCodewords(int ver, bool isMedium) {
    int ec = isMedium ? kEcPerBlockM[ver] : kEcPerBlockL[ver];
    int nb = isMedium ? kBlocksM[ver] : kBlocksL[ver];
    return NumRawDataModules(ver) / 8 - ec * nb;
}

int ByteCapacity(int ver, bool isMedium) {
    int dataBits = NumDataCodewords(ver, isMedium) * 8;
    int hdrBits = 4 + (ver <= 9 ? 8 : 16);
    return (dataBits - hdrBits) / 8;
}

uint8_t RsMul(uint8_t x, uint8_t y) {
    uint8_t z = 0;
    for (int i = 7; i >= 0; --i) {
        z = static_cast<uint8_t>((z << 1) ^ ((z >> 7) * 0x11Du));
        z ^= static_cast<uint8_t>(((y >> i) & 1u) * x);
    }
    return z;
}

std::vector<uint8_t> RsDivisor(int degree) {
    std::vector<uint8_t> result(static_cast<size_t>(degree), 0);
    result[static_cast<size_t>(degree - 1)] = 1;
    uint8_t root = 1;
    for (int i = 0; i < degree; ++i) {
        for (int j = 0; j < degree; ++j) {
            result[static_cast<size_t>(j)] = RsMul(result[static_cast<size_t>(j)], root);
            if (j + 1 < degree) {
                result[static_cast<size_t>(j)] ^= result[static_cast<size_t>(j + 1)];
            }
        }
        root = RsMul(root, 0x02u);
    }
    return result;
}

std::vector<uint8_t> RsRemainder(const std::vector<uint8_t>& data, const std::vector<uint8_t>& divisor) {
    std::vector<uint8_t> result(divisor.size(), 0);
    for (uint8_t b : data) {
        uint8_t factor = static_cast<uint8_t>(b ^ result[0]);
        result.erase(result.begin());
        result.push_back(0);
        for (size_t i = 0; i < divisor.size(); ++i) {
            result[i] ^= RsMul(divisor[i], factor);
        }
    }
    return result;
}

void AppendBits(std::vector<uint8_t>& bitBuf, uint32_t val, int len) {
    for (int i = len - 1; i >= 0; --i) {
        bitBuf.push_back(static_cast<uint8_t>((val >> i) & 1u));
    }
}

std::vector<int> GetAlignmentPatternPositions(int ver) {
    if (ver == 1) return {};
    int numAlign = ver / 7 + 2;
    int step = (ver == 32) ? 26 : ((ver * 4 + numAlign * 2 + 1) / (numAlign * 2 - 2)) * 2;
    std::vector<int> result;
    result.push_back(6);
    int pos = ver * 4 + 10;
    for (int i = numAlign - 1; i >= 1; --i) {
        result.insert(result.begin() + 1, pos);
        pos -= step;
    }
    return result;
}

struct QrBuilder {
    int ver = 0;
    int size = 0;
    bool isMedium = false;
    std::vector<uint8_t> modules;
    std::vector<uint8_t> isFunction;

    void SetFunc(int x, int y, bool dark) {
        modules[static_cast<size_t>(y * size + x)] = dark ? 1u : 0u;
        isFunction[static_cast<size_t>(y * size + x)] = 1u;
    }

    bool Mod(int x, int y) const {
        return modules[static_cast<size_t>(y * size + x)] != 0;
    }

    void DrawFinderPattern(int cx, int cy) {
        for (int dy = -4; dy <= 4; ++dy) {
            for (int dx = -4; dx <= 4; ++dx) {
                int xx = cx + dx;
                int yy = cy + dy;
                if (xx >= 0 && xx < size && yy >= 0 && yy < size) {
                    int dist = std::max(std::abs(dx), std::abs(dy));
                    SetFunc(xx, yy, dist != 2 && dist != 4);
                }
            }
        }
    }

    void DrawAlignmentPattern(int cx, int cy) {
        for (int dy = -2; dy <= 2; ++dy) {
            for (int dx = -2; dx <= 2; ++dx) {
                SetFunc(cx + dx, cy + dy, std::max(std::abs(dx), std::abs(dy)) != 1);
            }
        }
    }

    void DrawFormatBits(int mask) {
        // ECC format bits: L = 1 (01), M = 0 (00)
        int eccFmt = isMedium ? 0 : 1;
        int data = (eccFmt << 3) | mask;
        int rem = data;
        for (int i = 0; i < 10; ++i) {
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        }
        int bits = ((data << 10) | rem) ^ 0x5412;

        for (int i = 0; i <= 5; ++i) SetFunc(8, i, ((bits >> i) & 1) != 0);
        SetFunc(8, 7, ((bits >> 6) & 1) != 0);
        SetFunc(8, 8, ((bits >> 7) & 1) != 0);
        SetFunc(7, 8, ((bits >> 8) & 1) != 0);
        for (int i = 9; i < 15; ++i) SetFunc(14 - i, 8, ((bits >> i) & 1) != 0);

        for (int i = 0; i < 8; ++i) SetFunc(size - 1 - i, 8, ((bits >> i) & 1) != 0);
        for (int i = 8; i < 15; ++i) SetFunc(8, size - 15 + i, ((bits >> i) & 1) != 0);
        SetFunc(8, size - 8, true); // тёмный модуль
    }

    void DrawFunctionPatterns() {
        for (int i = 0; i < size; ++i) {
            SetFunc(6, i, i % 2 == 0);
            SetFunc(i, 6, i % 2 == 0);
        }
        DrawFinderPattern(3, 3);
        DrawFinderPattern(size - 4, 3);
        DrawFinderPattern(3, size - 4);

        auto aligns = GetAlignmentPatternPositions(ver);
        size_t numAlign = aligns.size();
        for (size_t i = 0; i < numAlign; ++i) {
            for (size_t j = 0; j < numAlign; ++j) {
                if ((i == 0 && j == 0) || (i == 0 && j == numAlign - 1) || (i == numAlign - 1 && j == 0)) {
                    continue;
                }
                DrawAlignmentPattern(aligns[i], aligns[j]);
            }
        }

        DrawFormatBits(0); // заглушка, позже обновим под лучшую маску

        if (ver >= 7) {
            int rem = ver;
            for (int i = 0; i < 12; ++i) {
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
            }
            int bits = (ver << 12) | rem;
            for (int i = 0; i < 18; ++i) {
                bool dark = ((bits >> i) & 1) != 0;
                int a = size - 11 + i % 3;
                int b = i / 3;
                SetFunc(a, b, dark);
                SetFunc(b, a, dark);
            }
        }
    }

    void DrawCodewords(const std::vector<uint8_t>& allCodewords) {
        size_t i = 0;
        for (int right = size - 1; right >= 1; right -= 2) {
            if (right == 6) right = 5;
            for (int vert = 0; vert < size; ++vert) {
                for (int j = 0; j < 2; ++j) {
                    int x = right - j;
                    bool upward = ((right + 1) & 2) == 0;
                    int y = upward ? (size - 1 - vert) : vert;
                    size_t idx = static_cast<size_t>(y * size + x);
                    if (!isFunction[idx] && i < allCodewords.size() * 8) {
                        modules[idx] = static_cast<uint8_t>((allCodewords[i >> 3] >> (7 - (i & 7))) & 1u);
                        ++i;
                    }
                }
            }
        }
    }

    void ApplyMask(int mask) {
        for (int y = 0; y < size; ++y) {
            for (int x = 0; x < size; ++x) {
                size_t idx = static_cast<size_t>(y * size + x);
                if (isFunction[idx]) continue;
                bool inv = false;
                switch (mask) {
                    case 0: inv = (x + y) % 2 == 0; break;
                    case 1: inv = y % 2 == 0; break;
                    case 2: inv = x % 3 == 0; break;
                    case 3: inv = (x + y) % 3 == 0; break;
                    case 4: inv = (x / 3 + y / 2) % 2 == 0; break;
                    case 5: inv = (x * y) % 2 + (x * y) % 3 == 0; break;
                    case 6: inv = ((x * y) % 2 + (x * y) % 3) % 2 == 0; break;
                    case 7: inv = ((x + y) % 2 + (x * y) % 3) % 2 == 0; break;
                }
                if (inv) modules[idx] ^= 1u;
            }
        }
    }

    int GetPenaltyScore() const {
        int result = 0;
        // N1: горизонтальные и вертикальные линии одинакового цвета >= 5
        auto finderAddHistory = [&](int curLen, std::array<int, 7>& hist) {
            if (hist[0] == 0) curLen += size;
            for (int k = 6; k >= 1; --k) hist[static_cast<size_t>(k)] = hist[static_cast<size_t>(k - 1)];
            hist[0] = curLen;
        };
        auto finderCountPatterns = [&](const std::array<int, 7>& hist) -> int {
            int n = hist[1];
            bool core = n > 0 && hist[2] == n && hist[3] == n * 3 && hist[4] == n && hist[5] == n;
            return (core && hist[0] >= n * 4 && hist[6] >= n ? 1 : 0) +
                   (core && hist[6] >= n * 4 && hist[0] >= n ? 1 : 0);
        };
        auto finderTerminateAndCount = [&](bool curColor, int curLen, std::array<int, 7>& hist) -> int {
            if (curColor) {
                finderAddHistory(curLen, hist);
                curLen = 0;
            }
            curLen += size;
            finderAddHistory(curLen, hist);
            return finderCountPatterns(hist);
        };

        for (int y = 0; y < size; ++y) {
            bool runColor = false;
            int runX = 0;
            std::array<int, 7> hist = {};
            for (int x = 0; x < size; ++x) {
                bool c = Mod(x, y);
                if (c == runColor) {
                    ++runX;
                    if (runX == 5) result += 3;
                    else if (runX > 5) result += 1;
                } else {
                    finderAddHistory(runX, hist);
                    if (!runColor) result += finderCountPatterns(hist) * 40;
                    runColor = c;
                    runX = 1;
                }
            }
            result += finderTerminateAndCount(runColor, runX, hist) * 40;
        }
        for (int x = 0; x < size; ++x) {
            bool runColor = false;
            int runY = 0;
            std::array<int, 7> hist = {};
            for (int y = 0; y < size; ++y) {
                bool c = Mod(x, y);
                if (c == runColor) {
                    ++runY;
                    if (runY == 5) result += 3;
                    else if (runY > 5) result += 1;
                } else {
                    finderAddHistory(runY, hist);
                    if (!runColor) result += finderCountPatterns(hist) * 40;
                    runColor = c;
                    runY = 1;
                }
            }
            result += finderTerminateAndCount(runColor, runY, hist) * 40;
        }
        // N2: блоки 2x2
        for (int y = 0; y < size - 1; ++y) {
            for (int x = 0; x < size - 1; ++x) {
                bool c = Mod(x, y);
                if (c == Mod(x + 1, y) && c == Mod(x, y + 1) && c == Mod(x + 1, y + 1)) {
                    result += 3;
                }
            }
        }
        // N4: баланс тёмных модулей
        int dark = 0;
        for (uint8_t m : modules) dark += m;
        int total = size * size;
        int k = (std::abs(dark * 20 - total * 10) + total - 1) / total - 1;
        if (k > 0) result += k * 10;
        return result;
    }
};

std::string StripBidiAndControlUtf8(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == '\r' || c == '\n' || c == '\t') {
            out.push_back(' ');
            continue;
        }
        if (c < 0x20 || c == 0x7F) {
            continue;
        }
        // U+061C (ALM): D8 9C
        if (c == 0xD8 && i + 1 < s.size() &&
            static_cast<unsigned char>(s[i + 1]) == 0x9C) {
            i += 1;
            continue;
        }
        // U+200E/U+200F, U+202A..U+202E (E2 80 xx)
        if (c == 0xE2 && i + 2 < s.size() &&
            static_cast<unsigned char>(s[i + 1]) == 0x80) {
            unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
            if (b2 == 0x8E || b2 == 0x8F || (b2 >= 0xAA && b2 <= 0xAE)) {
                i += 2;
                continue;
            }
        }
        // U+2066..U+2069 (E2 81 A6..A9)
        if (c == 0xE2 && i + 2 < s.size() &&
            static_cast<unsigned char>(s[i + 1]) == 0x81) {
            unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
            if (b2 >= 0xA6 && b2 <= 0xA9) {
                i += 2;
                continue;
            }
        }
        out.push_back(static_cast<char>(c));
    }
    return out;
}

std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (size_t i = 0; i < s.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            case '<':  out += "\\u003c"; break;
            case '>':  out += "\\u003e"; break;
            case '&':  out += "\\u0026"; break;
            default:
                if (c < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0xF]);
                    out.push_back(kHex[c & 0xF]);
                } else if (c == 0xE2 && i + 2 < s.size() &&
                           static_cast<unsigned char>(s[i + 1]) == 0x80 &&
                           (static_cast<unsigned char>(s[i + 2]) == 0xA8 ||
                            static_cast<unsigned char>(s[i + 2]) == 0xA9)) {
                    out += (static_cast<unsigned char>(s[i + 2]) == 0xA8) ? "\\u2028" : "\\u2029";
                    i += 2;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string TruncateUtf8(const std::string& s, size_t maxBytes) {
    if (s.size() <= maxBytes) return s;
    size_t cut = maxBytes;
    while (cut > 0 && (static_cast<unsigned char>(s[cut]) & 0xC0u) == 0x80u) {
        --cut;
    }
    return s.substr(0, cut);
}

bool IsValidViewerBaseUrl(const std::string& url) {
    const std::string prefix = "https://";
    if (url.size() <= prefix.size() || url.size() > 512) return false;
    if (url.rfind(prefix, 0) != 0) return false;
    // Требуем непустой хост до первого '/' или '?'
    size_t hostEnd = url.find_first_of("/?", prefix.size());
    if (hostEnd == prefix.size()) return false;
    for (unsigned char c : url) {
        if (c <= 0x20 || c >= 0x7F || c == '#' || c == '"' || c == '\'' ||
            c == '<' || c == '>' || c == '\\') {
            return false;
        }
    }
    return true;
}

std::vector<QrReportRow> MakeSortedRows(const std::vector<QrReportRow>& rows) {
    std::vector<QrReportRow> sorted = rows;
    std::stable_sort(sorted.begin(), sorted.end(), [](const QrReportRow& a, const QrReportRow& b) {
        return std::clamp(a.risk, 0, 2) > std::clamp(b.risk, 0, 2);
    });
    return sorted;
}

struct TruncStats {
    uint32_t flags = QR_TRUNC_NONE;
    size_t droppedHigh = 0;
    size_t droppedWarn = 0;
    size_t droppedInfo = 0;
};

void AccumulateDroppedRows(const std::vector<QrReportRow>& sortedRows, size_t take, TruncStats& stats) {
    if (take >= sortedRows.size()) return;
    stats.flags |= QR_TRUNC_ROWS;
    if (take == 0 && !sortedRows.empty()) {
        stats.flags |= QR_TRUNC_ALL_ROWS;
    }
    for (size_t i = take; i < sortedRows.size(); ++i) {
        int rv = std::clamp(sortedRows[i].risk, 0, 2);
        if (rv == 2) ++stats.droppedHigh;
        else if (rv == 1) ++stats.droppedWarn;
        else ++stats.droppedInfo;
    }
}

std::string SerializeCompactJson(
    const QrReportInput& in,
    const std::vector<QrReportRow>& sortedRows,
    size_t maxRows,
    size_t maxTextBytes,
    bool compact,
    TruncStats& outStats
) {
    outStats = TruncStats{};

    std::string ts = StripBidiAndControlUtf8(in.timestamp);
    if (compact && ts.size() > 16) {
        ts = TruncateUtf8(ts, 16); // ГГГГ-ММ-ДД ЧЧ:ММ
        outStats.flags |= QR_TRUNC_TIMESTAMP;
    }

    std::string branch = StripBidiAndControlUtf8(in.branch);
    std::string buildId = StripBidiAndControlUtf8(in.buildId);
    std::string baselineSrc = in.baselineLoaded ? StripBidiAndControlUtf8(in.baselineSource) : std::string();
    std::string uptime = StripBidiAndControlUtf8(in.uptime);

    std::string nonce = StripBidiAndControlUtf8(in.nonce);
    const size_t nonceLimit = compact ? 16 : 24;
    if (!nonce.empty() && nonce.size() > nonceLimit) {
        nonce = TruncateUtf8(nonce, nonceLimit);
        outStats.flags |= QR_TRUNC_META;
    }

    const size_t shaLen = compact ? 12 : 16;
    std::string selfSha = StripBidiAndControlUtf8(in.selfSha256);
    if (!selfSha.empty() && selfSha.size() > shaLen) {
        selfSha = TruncateUtf8(selfSha, shaLen);
        outStats.flags |= QR_TRUNC_HASHES;
    }

    std::string reportSha = StripBidiAndControlUtf8(in.reportSha256);
    if (!reportSha.empty() && reportSha.size() > shaLen) {
        reportSha = TruncateUtf8(reportSha, shaLen);
        outStats.flags |= QR_TRUNC_HASHES;
    }

    std::vector<std::string> skipped;
    const size_t maxSkCount = compact ? 8 : 16;
    const size_t maxSkBytes = compact ? 18 : 28;
    if (in.skippedSections.size() > maxSkCount) {
        outStats.flags |= QR_TRUNC_META;
    }
    const size_t skTake = std::min(maxSkCount, in.skippedSections.size());
    skipped.reserve(skTake);
    for (size_t i = 0; i < skTake; ++i) {
        std::string sk = StripBidiAndControlUtf8(in.skippedSections[i]);
        if (sk.size() > maxSkBytes) {
            sk = TruncateUtf8(sk, maxSkBytes);
            outStats.flags |= QR_TRUNC_META;
        }
        if (!sk.empty()) skipped.push_back(std::move(sk));
    }

    const size_t take = std::min(maxRows, sortedRows.size());
    AccumulateDroppedRows(sortedRows, take, outStats);

    struct EncodedRow {
        int risk;
        std::string sec;
        std::string name;
        std::string rsn;
        std::string path;
    };
    std::vector<EncodedRow> rowsOut;
    rowsOut.reserve(take);
    const size_t secLim = compact ? 18 : 28;
    const size_t nameLim = std::min<size_t>(compact ? 32 : 56, maxTextBytes);
    const size_t rsnLim = maxTextBytes;
    const size_t pathLim = maxTextBytes + 32;

    for (size_t i = 0; i < take; ++i) {
        const auto& r = sortedRows[i];
        std::string sec = StripBidiAndControlUtf8(r.section);
        std::string name = StripBidiAndControlUtf8(r.itemName);
        std::string rsn = StripBidiAndControlUtf8(r.reason);
        std::string path = StripBidiAndControlUtf8(r.path);
        std::string sha = StripBidiAndControlUtf8(r.sha256);

        if (sec.size() > secLim) {
            sec = TruncateUtf8(sec, secLim);
            outStats.flags |= QR_TRUNC_FIELDS;
        }
        if (name.size() > nameLim) {
            name = TruncateUtf8(name, nameLim);
            outStats.flags |= QR_TRUNC_FIELDS;
        }
        if (rsn.size() > rsnLim) {
            rsn = TruncateUtf8(rsn, rsnLim);
            outStats.flags |= QR_TRUNC_FIELDS;
        }
        if (compact) {
            if (!path.empty()) {
                path.clear();
                outStats.flags |= QR_TRUNC_PATHS;
            }
        } else if (path.size() > pathLim) {
            path = TruncateUtf8(path, pathLim);
            outStats.flags |= QR_TRUNC_PATHS;
        }
        if (!sha.empty()) {
            outStats.flags |= QR_TRUNC_HASHES;
        }
        rowsOut.push_back(EncodedRow{ std::clamp(r.risk, 0, 2), std::move(sec), std::move(name), std::move(rsn), std::move(path) });
    }

    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "{\"v\":1"
        << ",\"t\":\"" << JsonEscape(ts) << "\""
        << ",\"b\":\"" << JsonEscape(branch) << "\"";
    if (!buildId.empty()) oss << ",\"id\":\"" << JsonEscape(buildId) << "\"";
    if (!baselineSrc.empty()) oss << ",\"bl\":\"" << JsonEscape(baselineSrc) << "\"";
    if (!uptime.empty()) oss << ",\"up\":\"" << JsonEscape(uptime) << "\"";
    oss << ",\"a\":" << (in.isAdmin ? 1 : 0);
    if (in.incomplete) oss << ",\"inc\":1";
    if (in.whitelistActive) oss << ",\"wla\":1,\"wl\":" << in.whitelistSuppressed;
    if (!skipped.empty()) {
        oss << ",\"sk\":[";
        for (size_t i = 0; i < skipped.size(); ++i) {
            if (i > 0) oss << ",";
            oss << "\"" << JsonEscape(skipped[i]) << "\"";
        }
        oss << "]";
    }
    if (!nonce.empty()) oss << ",\"n\":\"" << JsonEscape(nonce) << "\"";
    if (!selfSha.empty()) oss << ",\"s\":\"" << JsonEscape(selfSha) << "\"";
    if (!reportSha.empty()) oss << ",\"c\":\"" << JsonEscape(reportSha) << "\"";
    oss << ",\"h\":" << in.countHigh
        << ",\"w\":" << in.countWarn
        << ",\"i\":" << in.countInfo
        << ",\"o\":" << in.countOk
        << ",\"e\":" << sortedRows.size();
    if (outStats.flags != QR_TRUNC_NONE) oss << ",\"tr\":" << outStats.flags;
    if (outStats.droppedHigh > 0) oss << ",\"dh\":" << outStats.droppedHigh;
    if (outStats.droppedWarn > 0) oss << ",\"dw\":" << outStats.droppedWarn;
    if (outStats.droppedInfo > 0) oss << ",\"di\":" << outStats.droppedInfo;
    oss << ",\"r\":[";

    for (size_t i = 0; i < rowsOut.size(); ++i) {
        if (i > 0) oss << ",";
        const auto& r = rowsOut[i];
        oss << "[" << r.risk
            << ",\"" << JsonEscape(r.sec) << "\""
            << ",\"" << JsonEscape(r.name) << "\""
            << ",\"" << JsonEscape(r.rsn) << "\""
            << ",\"" << JsonEscape(r.path) << "\"]";
    }
    oss << "]}";
    return oss.str();
}

std::string SerializeFullJson(
    const QrReportInput& in,
    const std::vector<QrReportRow>& sortedRows,
    size_t maxRows,
    TruncStats& outStats
) {
    outStats = TruncStats{};

    const size_t take = std::min(maxRows, sortedRows.size());
    AccumulateDroppedRows(sortedRows, take, outStats);

    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "{\"v\":1"
        << ",\"t\":\"" << JsonEscape(StripBidiAndControlUtf8(in.timestamp)) << "\""
        << ",\"b\":\"" << JsonEscape(StripBidiAndControlUtf8(in.branch)) << "\"";
    if (!in.buildId.empty()) oss << ",\"id\":\"" << JsonEscape(StripBidiAndControlUtf8(in.buildId)) << "\"";
    if (in.baselineLoaded && !in.baselineSource.empty()) {
        oss << ",\"bl\":\"" << JsonEscape(StripBidiAndControlUtf8(in.baselineSource)) << "\"";
    }
    if (!in.uptime.empty()) oss << ",\"up\":\"" << JsonEscape(StripBidiAndControlUtf8(in.uptime)) << "\"";
    oss << ",\"a\":" << (in.isAdmin ? 1 : 0);
    if (in.incomplete) oss << ",\"inc\":1";
    if (in.whitelistActive) oss << ",\"wla\":1,\"wl\":" << in.whitelistSuppressed;
    if (!in.skippedSections.empty()) {
        oss << ",\"sk\":[";
        bool firstSk = true;
        for (const auto& s : in.skippedSections) {
            std::string clean = StripBidiAndControlUtf8(s);
            if (clean.empty()) continue;
            if (!firstSk) oss << ",";
            firstSk = false;
            oss << "\"" << JsonEscape(clean) << "\"";
        }
        oss << "]";
    }
    if (!in.nonce.empty()) oss << ",\"n\":\"" << JsonEscape(StripBidiAndControlUtf8(in.nonce)) << "\"";
    if (!in.selfSha256.empty()) oss << ",\"s\":\"" << JsonEscape(StripBidiAndControlUtf8(in.selfSha256)) << "\"";
    if (!in.reportSha256.empty()) oss << ",\"c\":\"" << JsonEscape(StripBidiAndControlUtf8(in.reportSha256)) << "\"";
    oss << ",\"h\":" << in.countHigh
        << ",\"w\":" << in.countWarn
        << ",\"i\":" << in.countInfo
        << ",\"o\":" << in.countOk
        << ",\"e\":" << sortedRows.size();
    if (outStats.flags != QR_TRUNC_NONE) oss << ",\"tr\":" << outStats.flags;
    if (outStats.droppedHigh > 0) oss << ",\"dh\":" << outStats.droppedHigh;
    if (outStats.droppedWarn > 0) oss << ",\"dw\":" << outStats.droppedWarn;
    if (outStats.droppedInfo > 0) oss << ",\"di\":" << outStats.droppedInfo;
    oss << ",\"r\":[";

    for (size_t i = 0; i < take; ++i) {
        if (i > 0) oss << ",";
        const auto& r = sortedRows[i];
        std::string sha = StripBidiAndControlUtf8(r.sha256);
        oss << "[" << std::clamp(r.risk, 0, 2)
            << ",\"" << JsonEscape(StripBidiAndControlUtf8(r.section)) << "\""
            << ",\"" << JsonEscape(StripBidiAndControlUtf8(r.itemName)) << "\""
            << ",\"" << JsonEscape(StripBidiAndControlUtf8(r.reason)) << "\""
            << ",\"" << JsonEscape(StripBidiAndControlUtf8(r.path)) << "\"";
        if (!sha.empty()) {
            oss << ",\"" << JsonEscape(sha) << "\"";
        }
        oss << "]";
    }
    oss << "]}";
    return oss.str();
}

std::string UrlEncodeComponent(const std::string& s) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() * 3 / 2 + 16);
    for (unsigned char c : s) {
        bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                          (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
        if (unreserved) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0xF]);
            out.push_back(kHex[c & 0xF]);
        }
    }
    return out;
}

std::string TrimAsciiCopy(std::string s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) s.erase(s.begin());
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.pop_back();
    return s;
}

bool HttpPostFormUrlShortener(
    const wchar_t* host,
    const wchar_t* path,
    const std::string& expectedPrefix,
    const std::string& longUrl,
    std::string& outShortUrl,
    std::string& outError
) {
    outShortUrl.clear();
    outError.clear();
    if (!host || !path || expectedPrefix.empty()) {
        outError = "некорректные параметры сервиса";
        return false;
    }
    if (longUrl.empty() || longUrl.rfind("https://", 0) != 0) {
        outError = "разрешены только HTTPS-ссылки";
        return false;
    }
    if (longUrl.size() > kShortenerTinyMaxBytes) {
        outError = "URL превышает лимит " + std::to_string(kShortenerTinyMaxBytes) + " байт";
        return false;
    }

    std::string body = "url=" + UrlEncodeComponent(longUrl);
    constexpr size_t kMaxBodyBytes = kShortenerTinyMaxBytes * 3 + 16;
    if (body.size() > kMaxBodyBytes || body.size() > static_cast<size_t>(std::numeric_limits<DWORD>::max())) {
        outError = "тело запроса превышает допустимый лимит";
        return false;
    }

    HINTERNET hSession = WinHttpOpen(L"gcheck/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        outError = "WinHttpOpen failed";
        return false;
    }
    auto closeSession = MakeScopeExit([&]() { WinHttpCloseHandle(hSession); });
    WinHttpSetTimeouts(hSession, 4000, 4000, 6000, 6000);

    HINTERNET hConnect = WinHttpConnect(hSession, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConnect) {
        outError = "ошибка подключения";
        return false;
    }
    auto closeConnect = MakeScopeExit([&]() { WinHttpCloseHandle(hConnect); });

    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"POST", path, nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                            WINHTTP_FLAG_SECURE);
    if (!hRequest) {
        outError = "ошибка создания запроса";
        return false;
    }
    auto closeRequest = MakeScopeExit([&]() { WinHttpCloseHandle(hRequest); });

    DWORD disableFlags = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_REDIRECTS;
    if (!WinHttpSetOption(hRequest, WINHTTP_OPTION_DISABLE_FEATURE, &disableFlags, sizeof(disableFlags))) {
        outError = "не удалось применить политики WinHTTP";
        return false;
    }
    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if (!WinHttpSetOption(hRequest, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy))) {
        if (GetLastError() != ERROR_WINHTTP_INVALID_OPTION) {
            outError = "не удалось отключить редиректы WinHTTP";
            return false;
        }
    }
    DWORD enableFlags = WINHTTP_ENABLE_SSL_REVOCATION;
    if (!WinHttpSetOption(hRequest, WINHTTP_OPTION_ENABLE_FEATURE, &enableFlags, sizeof(enableFlags))) {
        outError = "не удалось включить проверку отзыва TLS-сертификата";
        return false;
    }

    const wchar_t* hdr = L"Content-Type: application/x-www-form-urlencoded\r\n";
    const DWORD bodyLen = static_cast<DWORD>(body.size());
    if (!WinHttpSendRequest(hRequest, hdr, static_cast<DWORD>(-1),
                            const_cast<char*>(body.data()), bodyLen, bodyLen, 0) ||
        !WinHttpReceiveResponse(hRequest, nullptr)) {
        outError = "ошибка сети / таймаут";
        return false;
    }

    DWORD statusCode = 0;
    DWORD sz = sizeof(statusCode);
    if (!WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &sz, WINHTTP_NO_HEADER_INDEX) ||
        sz != sizeof(statusCode)) {
        outError = "не удалось прочитать HTTP-статус";
        return false;
    }
    if (statusCode != 200) {
        outError = "HTTP " + std::to_string(statusCode);
        return false;
    }

    std::string respBody;
    constexpr size_t kMaxResp = 512;
    DWORD avail = 0;
    for (;;) {
        if (!WinHttpQueryDataAvailable(hRequest, &avail)) {
            outError = "ошибка чтения ответа сервиса";
            return false;
        }
        if (avail == 0) break;
        if (respBody.size() >= kMaxResp) {
            outError = "ответ сервиса слишком большой";
            return false;
        }
        size_t toRead = std::min<size_t>(avail, kMaxResp - respBody.size());
        std::string chunk(toRead, '\0');
        DWORD got = 0;
        if (!WinHttpReadData(hRequest, chunk.data(), static_cast<DWORD>(toRead), &got)) {
            outError = "ошибка чтения ответа сервиса";
            return false;
        }
        if (got == 0) break;
        chunk.resize(got);
        respBody += chunk;
    }

    std::string candidate = TrimAsciiCopy(respBody);
    if (candidate.rfind(expectedPrefix, 0) != 0) {
        outError = "неожиданный ответ сервиса";
        return false;
    }
    std::string suffix = candidate.substr(expectedPrefix.size());
    if (suffix.empty() || suffix.size() > 32) {
        outError = "некорректная длина кода ссылки";
        return false;
    }
    for (unsigned char c : suffix) {
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '-';
        if (!ok) {
            outError = "некорректные символы в ссылке";
            return false;
        }
    }
    outShortUrl = std::move(candidate);
    return true;
}

} // namespace

std::string BuildFullReportUrl(
    const QrReportInput& input,
    size_t maxUrlLen,
    size_t& outIncludedRows,
    size_t& outJsonBytes,
    size_t& outDeflatedBytes,
    uint32_t* outTruncFlags,
    size_t* outDroppedHigh,
    size_t* outDroppedWarn,
    size_t* outDroppedInfo
) {
    outIncludedRows = 0;
    outJsonBytes = 0;
    outDeflatedBytes = 0;
    if (outTruncFlags) *outTruncFlags = QR_TRUNC_NONE;
    if (outDroppedHigh) *outDroppedHigh = 0;
    if (outDroppedWarn) *outDroppedWarn = 0;
    if (outDroppedInfo) *outDroppedInfo = 0;
    if (!IsValidViewerBaseUrl(input.baseViewerUrl)) return {};

    std::vector<QrReportRow> sortedRows = MakeSortedRows(input.rows);

    auto makeForRows = [&](size_t rowsCount, size_t& jb, size_t& db, TruncStats& st) -> std::string {
        std::string json = SerializeFullJson(input, sortedRows, rowsCount, st);
        std::vector<uint8_t> raw(json.begin(), json.end());
        auto defl = DeflateRaw(raw);
        jb = raw.size();
        db = defl.size();
        return input.baseViewerUrl + "#" + Base64UrlEncode(defl);
    };

    auto commitStats = [&](const TruncStats& st) {
        if (outTruncFlags) *outTruncFlags = st.flags;
        if (outDroppedHigh) *outDroppedHigh = st.droppedHigh;
        if (outDroppedWarn) *outDroppedWarn = st.droppedWarn;
        if (outDroppedInfo) *outDroppedInfo = st.droppedInfo;
    };

    // Сначала пробуем ВЕСЬ отчёт целиком (без какого-либо укорочения строк и путей)
    size_t jb = 0, db = 0;
    TruncStats fullStats;
    std::string full = makeForRows(sortedRows.size(), jb, db, fullStats);
    if (full.size() <= maxUrlLen) {
        outIncludedRows = sortedRows.size();
        outJsonBytes = jb;
        outDeflatedBytes = db;
        commitStats(fullStats);
        return full;
    }

    // Если отчёт гигантский (> 15 КБ сжатый), отбрасываем только хвост (приоритет: HIGH -> WARN -> INFO)
    size_t lo = 0, hi = sortedRows.size();
    size_t bestRows = 0;
    std::string bestUrl;
    size_t bestJb = 0, bestDb = 0;
    TruncStats bestStats;
    while (lo <= hi) {
        size_t mid = lo + (hi - lo) / 2;
        size_t tjb = 0, tdb = 0;
        TruncStats tst;
        std::string u = makeForRows(mid, tjb, tdb, tst);
        if (u.size() <= maxUrlLen) {
            bestRows = mid;
            bestUrl = std::move(u);
            bestJb = tjb;
            bestDb = tdb;
            bestStats = tst;
            lo = mid + 1;
        } else {
            if (mid == 0) break;
            hi = mid - 1;
        }
    }
    if (!bestUrl.empty()) {
        outIncludedRows = bestRows;
        outJsonBytes = bestJb;
        outDeflatedBytes = bestDb;
        commitStats(bestStats);
        return bestUrl;
    }
    return {};
}

bool ShortenUrlViaClickers(
    const std::string& longUrl,
    std::string& outShortUrl,
    std::string& outService,
    std::string& outError
) {
    outShortUrl.clear();
    outService.clear();
    outError.clear();
    if (longUrl.empty() || longUrl.rfind("https://", 0) != 0) {
        outError = "пустой или небезопасный URL";
        return false;
    }

    std::string clckErr;
    // Яндекс clck.ru надёжно проходит через sba.yandex.ru до kShortenerClckMaxBytes символов
    if (longUrl.size() <= kShortenerClckMaxBytes) {
        if (HttpPostFormUrlShortener(kShortenerClckHost, kShortenerClckPath, kShortenerClckPrefix, longUrl, outShortUrl, clckErr)) {
            outService = "clck.ru";
            return true;
        }
    } else {
        clckErr = "длина > " + std::to_string(kShortenerClckMaxBytes) + " байт";
    }

    // Резерв для больших отчётов (до kShortenerTinyMaxBytes байт) или при сбое clck.ru — tinyurl.com
    std::string tinyErr;
    if (longUrl.size() <= kShortenerTinyMaxBytes) {
        if (HttpPostFormUrlShortener(kShortenerTinyHost, kShortenerTinyPath, kShortenerTinyPrefix, longUrl, outShortUrl, tinyErr)) {
            outService = "tinyurl.com";
            return true;
        }
    } else {
        tinyErr = "длина > " + std::to_string(kShortenerTinyMaxBytes) + " байт";
    }

    outError = "clck.ru: " + clckErr + "; tinyurl.com: " + tinyErr;
    return false;
}

bool EncodeQrCode(const std::string& bytes, QrCode& outQr, bool preferMediumEcc) {
    outQr = QrCode{};
    const int maxCap = ByteCapacity(40, false);
    if (maxCap <= 0 || bytes.size() > static_cast<size_t>(maxCap)) return false;
    const int len = static_cast<int>(bytes.size());

    int chosenVer = 0;
    bool chosenMedium = false;

    if (preferMediumEcc) {
        // Используем уровень коррекции M (15%), если вмещается до Version 25 (комфортное сканирование с экрана)
        for (int v = 1; v <= 25; ++v) {
            if (len <= ByteCapacity(v, true)) {
                chosenVer = v;
                chosenMedium = true;
                break;
            }
        }
    }
    if (chosenVer == 0) {
        for (int v = 1; v <= 40; ++v) {
            if (len <= ByteCapacity(v, false)) {
                chosenVer = v;
                chosenMedium = false;
                break;
            }
        }
    }
    if (chosenVer == 0) return false;

    const int dataCw = NumDataCodewords(chosenVer, chosenMedium);
    std::vector<uint8_t> bitBuf;
    bitBuf.reserve(static_cast<size_t>(dataCw * 8 + 16));
    AppendBits(bitBuf, 0b0100, 4); // Byte mode
    AppendBits(bitBuf, static_cast<uint32_t>(len), chosenVer <= 9 ? 8 : 16);
    for (unsigned char b : bytes) AppendBits(bitBuf, b, 8);

    const size_t dataBitsCap = static_cast<size_t>(dataCw * 8);
    AppendBits(bitBuf, 0, static_cast<int>(std::min<size_t>(4, dataBitsCap - bitBuf.size())));
    while (bitBuf.size() % 8 != 0) bitBuf.push_back(0);
    for (uint8_t padByte = 0xECu; bitBuf.size() < dataBitsCap; padByte ^= (0xECu ^ 0x11u)) {
        AppendBits(bitBuf, padByte, 8);
    }

    std::vector<uint8_t> dataBytes(static_cast<size_t>(dataCw), 0);
    for (size_t i = 0; i < dataBitsCap; ++i) {
        dataBytes[i >> 3] |= static_cast<uint8_t>(bitBuf[i] << (7 - (i & 7)));
    }

    // Разбивка на блоки Reed-Solomon и чередование кодовых слов
    int numBlocks = chosenMedium ? kBlocksM[chosenVer] : kBlocksL[chosenVer];
    int blockEcLen = chosenMedium ? kEcPerBlockM[chosenVer] : kEcPerBlockL[chosenVer];
    int rawCw = NumRawDataModules(chosenVer) / 8;
    int numShortBlocks = numBlocks - rawCw % numBlocks;
    int shortBlockLen = rawCw / numBlocks;

    std::vector<std::vector<uint8_t>> blocks(static_cast<size_t>(numBlocks));
    auto rsDiv = RsDivisor(blockEcLen);
    int k = 0;
    for (int i = 0; i < numBlocks; ++i) {
        int datLen = shortBlockLen - blockEcLen + (i < numShortBlocks ? 0 : 1);
        std::vector<uint8_t> dat(dataBytes.begin() + k, dataBytes.begin() + k + datLen);
        k += datLen;
        auto ecc = RsRemainder(dat, rsDiv);
        if (i < numShortBlocks) dat.push_back(0); // временный выравниватель для чередования
        dat.insert(dat.end(), ecc.begin(), ecc.end());
        blocks[static_cast<size_t>(i)] = std::move(dat);
    }

    std::vector<uint8_t> interleaved;
    interleaved.reserve(static_cast<size_t>(rawCw));
    for (size_t i = 0; i < blocks[0].size(); ++i) {
        for (int j = 0; j < numBlocks; ++j) {
            if (static_cast<int>(i) != shortBlockLen - blockEcLen || j >= numShortBlocks) {
                interleaved.push_back(blocks[static_cast<size_t>(j)][i]);
            }
        }
    }

    QrBuilder qb;
    qb.ver = chosenVer;
    qb.size = chosenVer * 4 + 17;
    qb.isMedium = chosenMedium;
    qb.modules.assign(static_cast<size_t>(qb.size * qb.size), 0);
    qb.isFunction.assign(static_cast<size_t>(qb.size * qb.size), 0);
    qb.DrawFunctionPatterns();
    qb.DrawCodewords(interleaved);

    int bestMask = 0;
    int bestPenalty = INT_MAX;
    for (int m = 0; m < 8; ++m) {
        qb.ApplyMask(m);
        qb.DrawFormatBits(m);
        int pen = qb.GetPenaltyScore();
        if (pen < bestPenalty) {
            bestPenalty = pen;
            bestMask = m;
        }
        qb.ApplyMask(m); // откат
    }
    qb.ApplyMask(bestMask);
    qb.DrawFormatBits(bestMask);

    outQr.version = chosenVer;
    outQr.size = qb.size;
    outQr.eccLevel = chosenMedium ? 'M' : 'L';
    outQr.modules = std::move(qb.modules);
    return true;
}

QrReportBundle BuildQrReportBundle(const QrReportInput& input) {
    QrReportBundle best;
    std::vector<QrReportRow> sortedRows = MakeSortedRows(input.rows);
    best.totalRows = sortedRows.size();
    if (!IsValidViewerBaseUrl(input.baseViewerUrl)) return best;

    // В компактном режиме целимся в <= 450 байт URL (QR v10–v16 ECC M, крупные квадраты для демки Discord!).
    // В полном режиме допускаем до 1850 байт (максимум строк с путями, до v30L).
    const size_t maxUrlBudget = input.compactMode ? 450 : 1850;
    const std::vector<size_t> textLimits = input.compactMode
        ? std::vector<size_t>{ 52, 34 }
        : std::vector<size_t>{ 120, 76, 48 };

    auto tryBuild = [&](size_t rowsCount, size_t txtLimit, size_t budget, bool compactFlag) -> bool {
        TruncStats stats;
        std::string json = SerializeCompactJson(input, sortedRows, rowsCount, txtLimit, compactFlag, stats);
        std::vector<uint8_t> raw(json.begin(), json.end());
        auto defl = DeflateRaw(raw);
        std::string url = input.baseViewerUrl + "#" + Base64UrlEncode(defl);
        if (url.size() > budget) return false;
        QrCode qr;
        if (!EncodeQrCode(url, qr, true)) return false;
        best.ok = true;
        best.url = std::move(url);
        best.qr = std::move(qr);
        best.includedRows = std::min(rowsCount, sortedRows.size());
        best.jsonBytes = raw.size();
        best.deflatedBytes = defl.size();
        best.truncFlags = stats.flags;
        best.droppedHigh = stats.droppedHigh;
        best.droppedWarn = stats.droppedWarn;
        best.droppedInfo = stats.droppedInfo;
        best.truncated = (stats.flags != QR_TRUNC_NONE);
        best.pathsDropped = ((stats.flags & QR_TRUNC_PATHS) != 0);
        return true;
    };

    // Бинарный поиск максимального числа строк при лучшем ограничении длины полей
    for (size_t tl : textLimits) {
        size_t lo = 0, hi = sortedRows.size();
        size_t bestRows = 0;
        bool anyOk = false;
        while (lo <= hi) {
            size_t mid = lo + (hi - lo) / 2;
            TruncStats probeStats;
            std::string json = SerializeCompactJson(input, sortedRows, mid, tl, input.compactMode, probeStats);
            std::vector<uint8_t> raw(json.begin(), json.end());
            auto defl = DeflateRaw(raw);
            std::string url = input.baseViewerUrl + "#" + Base64UrlEncode(defl);
            if (url.size() <= maxUrlBudget) {
                anyOk = true;
                bestRows = mid;
                lo = mid + 1;
            } else {
                if (mid == 0) break;
                hi = mid - 1;
            }
        }
        if (anyOk && (bestRows > 0 || sortedRows.empty())) {
            if (tryBuild(bestRows, tl, maxUrlBudget, input.compactMode)) return best;
        }
    }

    // Фоллбэк: только шапка (0 строк) — всегда ультракомпактный QR даже в v10–v13
    if (tryBuild(0, 34, input.compactMode ? 650 : 2900, true)) return best;
    return best;
}

} // namespace gmc
