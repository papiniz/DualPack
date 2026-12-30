#pragma once

#include "core/Json.hpp"
#include "pe/PeAnalyzer.hpp"
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace dp {

struct FileInspectionInfo {
    bool exists = false;
    bool compatible = false;
    std::string fileName;
    std::string extension;      // e.g. ".exe"
    std::string detectedType;   // "exe", "dll", "bat", "cmd", "ps1", "vbs", "sys", "custom"
    std::string originalPath;
    uint64_t fileSize = 0;
    std::string sha256;
    std::string fileVersion;
    std::string fileDescription;
    std::string architecture;   // "x64", "x86", "ARM64", "Script", "Data"
    std::string vmCompatibility;
    std::vector<std::string> dependencies;
    std::vector<std::string> warnings;
    std::string rejectionReason;
    PeAnalysisReport peAnalysis;

    Json toJson() const;
};

class CompatibilityEngine {
public:
    static FileInspectionInfo inspectFile(const std::filesystem::path& path, const std::string& customExtensionsCsv = "");
    static std::string classifyExtension(const std::string& extLower, const std::string& customExtensionsCsv = "");
};

} // namespace dp
