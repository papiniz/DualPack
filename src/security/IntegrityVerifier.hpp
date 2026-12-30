#pragma once

#include "core/Json.hpp"
#include "core/Result.hpp"
#include "pe/PeAnalyzer.hpp"
#include <filesystem>
#include <string>
#include <vector>

namespace dp {

struct SignatureStatus {
    bool isSigned = false;
    bool isValid = false;
    std::string status; // "valid", "unsigned", "revoked_or_untrusted", "invalid_hash", "error"
    std::string signerSubject;
    std::string detail;
};

struct AnomalyCheckResult {
    std::string name;
    std::string status; // "ok", "warning", "fail"
    std::string detail;
};

struct DiagnosticsReport {
    bool overallPassed = false;
    std::string filePath;
    std::string fileSha256;
    PeAnalysisReport peReport;
    SignatureStatus signature;

    bool customVmSectionPresent = false;
    bool containerParsed = false;
    bool keyUnsealed = false;
    bool manifestIntegrityOk = false;
    bool noncesUnique = false;
    bool vmBytecodeVerified = false;
    bool vmPolicyExecutedOk = false;
    uint64_t vmCycles = 0;
    bool allPayloadsAuthenticated = false;
    bool staticExposureClean = true;

    std::vector<AnomalyCheckResult> anomalyChecks;
    std::vector<std::string> exposedFindings;
    std::vector<std::string> errors;
    std::vector<std::string> warnings;

    Json toJson() const;
};

class IntegrityVerifier {
public:
    static SignatureStatus verifyAuthenticode(const std::filesystem::path& filePath);
    static DiagnosticsReport diagnoseBundle(const std::filesystem::path& exePath, const std::string& passphrase = "");
    static std::vector<AnomalyCheckResult> analyzeBuildAnomalies(
        const DiagnosticsReport& baseReport,
        const std::filesystem::path& exePath);
    static std::vector<std::string> auditStaticExposure(
        const std::filesystem::path& exePath,
        const std::vector<std::string>& sensitiveTokens);
};

} // namespace dp
