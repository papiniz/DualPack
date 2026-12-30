#pragma once

#include "core/Result.hpp"
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace dp {

struct PeSectionInfo {
    std::string name;
    uint32_t virtualSize = 0;
    uint32_t virtualAddress = 0;
    uint32_t rawSize = 0;
    uint32_t rawOffset = 0;
    uint32_t characteristics = 0;
    double entropy = 0.0;
    std::string classification;  // e.g. "Normal Code", "Resource Data (compressed icon frames)", "DPKG/DPVM Container"
    std::string integrityStatus = "valid";
};

struct PeDirectoryInfo {
    std::string name;
    uint32_t virtualAddress = 0;
    uint32_t size = 0;
    bool present = false;
};

struct PeImportEntry {
    std::string dllName;
    std::vector<std::string> functions;
};

struct PeAnalysisReport {
    bool isValidPe = false;
    bool isPe32Plus = false;
    bool isDll = false;
    bool isDriver = false;
    std::string architecture;   // "x86", "x64", "ARM64", "Unknown"
    std::string subsystem;      // "Windows GUI", "Windows Console", "Native", etc.
    uint64_t imageBase = 0;
    uint32_t entryPointRva = 0;
    uint32_t sectionAlignment = 0;
    uint32_t fileAlignment = 0;
    uint32_t sizeOfImage = 0;
    uint32_t sizeOfHeaders = 0;
    uint32_t sizeOfInitializedData = 0;
    uint32_t timeDateStamp = 0;
    uint32_t debugTimeDateStamp = 0;
    std::string debugPdbPath;
    uint64_t diskFileSize = 0;
    uint32_t headerCheckSum = 0;
    uint32_t computedCheckSum = 0;
    bool checkSumMatches = false;
    double overallEntropy = 0.0;

    bool hasCustomVmSection = false;
    bool hasAuthenticodeTable = false;
    bool sectionTableConsistent = false;
    bool importTableValid = false;
    bool resourceDirectoryValid = false;
    bool hasVersionResource = false;
    bool hasIconResource = false;
    bool hasManifestResource = false;
    uint32_t resourceLeafCount = 0;
    std::string manifestExecutionLevel; // "asInvoker", "requireAdministrator", or ""
    uint64_t codeSectionHash64 = 0;
    uint64_t rsrcSectionHash64 = 0;

    std::vector<PeSectionInfo> sections;
    std::vector<PeDirectoryInfo> directories;
    std::vector<PeImportEntry> imports;
    std::vector<std::string> exportNames;
    std::vector<std::string> warnings;
    std::string error;
};

class PeAnalyzer {
public:
    static PeAnalysisReport analyzeFile(const std::filesystem::path& path);
    static PeAnalysisReport analyzeBuffer(const uint8_t* data, size_t size);

    static uint32_t rvaToFileOffset(const std::vector<PeSectionInfo>& sections, uint32_t rva);
    static uint32_t computePeCheckSum(const uint8_t* data, size_t size, size_t checkSumFieldOffset);
    static std::string characteristicsToString(uint32_t ch);
};

} // namespace dp
