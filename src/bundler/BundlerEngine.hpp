#pragma once

#include "compression/Compressor.hpp"
#include "core/Json.hpp"
#include "core/Result.hpp"
#include "crypto/KeyManager.hpp"
#include "metadata/MetadataEditor.hpp"
#include "packaging/PackageFormat.hpp"
#include "pe/PeAnalyzer.hpp"
#include "security/CodeSigner.hpp"
#include "security/CompatibilityEngine.hpp"
#include "security/IntegrityVerifier.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace dp {

enum class ProtectionProfileKind {
    Basic = 0,
    Balanced = 1,
    Advanced = 2,
    Custom = 3
};

struct ProtectionFeatureDesc {
    uint32_t flagBit = 0;
    std::string id;
    std::string name;
    std::string description;
    std::string securityPurpose;
    std::string compatibility;
    std::string performanceCost;
    std::string requirements;
    bool enabled = false;
    std::string verificationStatus; // "verified", "untested", "failed", "disabled"
    Json toJson() const;
};

struct BuildRequest {
    std::vector<PayloadInputSpec> payloads;
    std::filesystem::path runtimeStubPath;
    std::filesystem::path outputExePath;
    std::string customExtensionsCsv;

    ProtectionProfileKind profile = ProtectionProfileKind::Balanced;
    uint32_t protectionFlags = 0;
    ProtectionConfig protectionPolicy;
    CompressionAlgo compression = CompressionAlgo::Balanced;
    LaunchMode launchMode = LaunchMode::Simultaneous;
    WorkingDirMode workingDirMode = WorkingDirMode::TempWorkspace;
    bool singleInstance = false;
    bool randomizeStagingPaths = true;
    std::string mutexName;
    std::map<std::string, std::string> customEnvVars;
    uint32_t packageVersion = 1;
    KeyProtectionMode keyMode = KeyProtectionMode::StandardEnvelope;
    std::string passphrase;

    ExeMetadata metadata;
    ExecutionLevel executionLevel = ExecutionLevel::AsInvoker;
    CodeSignOptions signing;
    std::filesystem::path customIconPath;
    std::vector<uint8_t> extractedIconBytes;
    bool restoreDefaultIcon = false;
    bool requireSignedOutputCheck = false;

    Json toProjectJson() const;
    static Expected<BuildRequest> fromProjectJson(const Json& j);
};

struct VerificationStepResult {
    std::string name;
    bool passed = false;
    std::string detail;
};

struct BuildReport {
    bool success = false;
    bool cancelled = false;
    std::string buildId;
    std::string timestamp;
    std::string profileName;
    std::string outputExePath;
    std::string outputSha256;
    double durationMs = 0.0;

    uint64_t sourceTotalBytes = 0;
    uint64_t compressedTotalBytes = 0;
    uint64_t finalExeBytes = 0;
    double compressionRatio = 1.0;

    std::string encryptionAlgorithm = "None";
    std::string compressionAlgorithm = "none";
    bool keyGenerationOk = false;
    bool metadataApplied = false;
    bool iconApplied = false;
    bool manifestApplied = false;
    bool allVerificationsPassed = false;
    ExeMetadata verifiedMetadata;
    std::string executionLevel = "asInvoker";

    std::vector<FileInspectionInfo> payloadInspections;
    std::vector<ProtectionFeatureDesc> featureStatuses;
    DiagnosticsReport diagnostics;
    std::vector<VerificationStepResult> verificationSteps;
    std::vector<std::string> warnings;
    std::vector<std::string> failedFeatures;
    std::string errorMessage;

    Json toJson() const;
};

class BundlerEngine {
public:
    using ProgressCb = std::function<void(int percent, const std::string& stage)>;

    static uint32_t flagsForProfile(ProtectionProfileKind kind);
    static const char* profileName(ProtectionProfileKind kind);
    static ProtectionProfileKind profileFromName(const std::string& name);

    static std::vector<ProtectionFeatureDesc> describeProtectionFeatures(uint32_t activeFlags);

    static BuildReport build(
        const BuildRequest& req,
        std::atomic<bool>* cancelFlag = nullptr,
        ProgressCb progressCb = nullptr);
};

} // namespace dp
