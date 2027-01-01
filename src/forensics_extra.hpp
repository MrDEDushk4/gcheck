#pragma once

#include "forensics.hpp"

#include <string>
#include <vector>

namespace gmc {

struct ExtraForensicsResult {
    size_t pcaEntriesChecked = 0;
    size_t psLinesChecked = 0;
    size_t runMruChecked = 0;
    size_t jumpListsChecked = 0;
    size_t dnsEntriesChecked = 0;
    size_t usnRecordsChecked = 0;
    size_t freshFilesChecked = 0;
    std::vector<ForensicFinding> launchFindings; // PCA, PS, RunMRU, TypedPaths, JumpLists, DNS, USN, FreshFiles, Amcache
    std::vector<TamperFinding> tamperFindings;   // Hosts, ClockChange, USN Reset, PCA Cleared
    std::vector<std::string> warnings;
};

ExtraForensicsResult ScanExtendedForensics(bool includeUsn = true);

// Прямое сравнение UTC FILETIME с текущим временем (без строковых преобразований и сдвигов DST)
bool IsFileTimeWithinMinutes(uint64_t fileTimeTicks, int minutes);

// Проверка, попадает ли строка формата "ГГГГ-ММ-ДД ЧЧ:ММ:СС" в последние N минут (локальное время)
bool IsLocalTimestampWithinMinutes(const std::string& timestamp, int minutes);

} // namespace gmc
