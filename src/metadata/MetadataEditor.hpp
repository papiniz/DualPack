#pragma once

#include "core/Json.hpp"
#include "core/Result.hpp"
#include <cstdint>
#include <filesystem>
#include <string>

namespace dp {

enum class ExecutionLevel {
    AsInvoker = 0,
    RequireAdministrator = 1
};

const char* executionLevelName(ExecutionLevel lvl);
ExecutionLevel executionLevelFromName(const std::string& name);

struct ExeMetadata {
    std::string productName = "DualPack Bundle";
    std::string fileDescription = "DualPack Self-Contained Executable";
    std::string companyName = "DualPack";
    std::string internalName = "DualPackRuntime";
    std::string originalFilename = "DualPackBundle.exe";
    std::string productVersion = "1.0.0.0";
    std::string fileVersion = "1.0.0.0";
    std::string copyright = "Copyright (c) 2026";
    std::string legalTrademarks;
    std::string comments;
    uint16_t languageId = 0x0409; // English (United States)
    uint16_t codePage = 0x04B0;   // Unicode UTF-16LE (1200)

    Json toJson() const;
    static ExeMetadata fromJson(const Json& j);
};

class MetadataEditor {
public:
    // Reads existing VERSIONINFO fields from any PE executable or DLL.
    static Expected<ExeMetadata> readMetadata(const std::filesystem::path& pePath);

    // Writes complete RT_VERSION (VS_VERSION_INFO + StringFileInfo + VarFileInfo) to target EXE
    // and reads it back to confirm Windows VERSIONINFO API consistency.
    static Result writeMetadata(const std::filesystem::path& exePath, const ExeMetadata& meta);

    // Verifies all 10 metadata strings + languageId/codePage match expected values.
    static bool verifyMetadataEquals(const ExeMetadata& expected, const ExeMetadata& actual, std::string& mismatchDetail);

    // Writes standard Windows application RT_MANIFEST (asInvoker or requireAdministrator).
    static Result writeExecutionManifest(const std::filesystem::path& exePath, ExecutionLevel level);

    // Builds the raw Win32 VS_VERSION_INFO binary blob.
    static std::vector<uint8_t> buildVersionInfoBlob(const ExeMetadata& meta);
};

} // namespace dp
