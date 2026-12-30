#pragma once

#include "protection/BinarySignatureDatabase.hpp"
#include "protection/ProtectionTypes.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace dp {

struct DriverInspectionResult {
    std::filesystem::path filePath;
    std::string detectionMethod;
    std::string verificationStatus; // "confirmed_match", "partial_evidence", "unknown", "missing"
    uint32_t confidenceLevel = 0;
    std::vector<std::string> matchedMarkerIds;
    std::string evidence;
    std::string timestamp;
    bool isValidPe = false;
    std::string architecture;

    Json toJson() const;
};

class DriverIdentity {
public:
    // Inspects a specific binary file (driver, dyndata, pdb, inf) independent of filename or SHA-256.
    static DriverInspectionResult inspectBinaryFile(
        const std::filesystem::path& filePath,
        const BinarySignatureDatabase& db,
        uint32_t minIndependentEvidence = 2);

    // Evaluates the live system (loaded kernel drivers + Services Parameters\DynDataDirectory)
    // using the configured VMHardenedLoader policy.
    static ModuleAssessmentResult evaluateLive(const VmHardenedLoaderConfig& cfg);
};

} // namespace dp
