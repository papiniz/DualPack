#pragma once

#include "compression/Compressor.hpp"
#include "core/Json.hpp"
#include "core/Result.hpp"
#include "core/SecureBuffer.hpp"
#include "crypto/CryptoEngine.hpp"
#include "crypto/KeyManager.hpp"
#include "protection/ProtectionTypes.hpp"
#include "vm/CustomVm.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace dp {

enum class LaunchMode : uint8_t {
    SequentialAB = 0, // Run payload 0, wait or continue, then payload 1
    SequentialBA = 1, // Run payload 1 first, then payload 0
    Simultaneous = 2  // Launch both concurrently and monitor both
};

enum class WorkingDirMode : uint8_t {
    TempWorkspace = 0,     // Isolated temp extraction folder
    BundleExeDirectory = 1 // Directory where the standalone EXE itself resides
};

enum ProtectionFlagBits : uint32_t {
    ProtPayloadEncryption     = 1u << 0,
    ProtPerBuildKey           = 1u << 1,
    ProtManifestIntegrity     = 1u << 2,
    ProtSignatureVerify       = 1u << 3,
    ProtCompression           = 1u << 4,
    ProtCustomVm              = 1u << 5,
    ProtRuntimeIntegrity      = 1u << 6,
    ProtSecureMemory          = 1u << 7,
    ProtPeAnalysis            = 1u << 8,
    ProtAutomaticCleanup      = 1u << 9,
    ProtDependencyValidation  = 1u << 10,
    ProtRuntimeErrorProtect   = 1u << 11,
    ProtEncryptManifest       = 1u << 12
};

struct PayloadInputSpec {
    std::filesystem::path sourcePath;
    std::string virtualName;     // Deduplicated filename inside package
    std::string extension;       // Lowercase without dot e.g. "exe", "dll", "ps1"
    std::string payloadType;     // "exe", "dll", "bat", "cmd", "ps1", "vbs", "sys", "custom"
    std::string arguments;
    std::string fileVersion;
    std::string fileDescription;
    std::string dllEntryPoint = "DualPackPluginMain";
    bool waitForExit = true;
    bool extractOnly = false;    // Companion asset: extracted alongside executables, not launched
    bool allowCustomVmPolicy = true;
};

struct ChunkFrameInfo {
    uint64_t offsetInContainer = 0;
    uint32_t originalChunkSize = 0;
    uint32_t compressedChunkSize = 0;
    uint32_t storedChunkSize = 0;
    std::array<uint8_t, kGcmNonceSize> nonce{};
    std::array<uint8_t, kGcmTagSize> tag{};
};

struct PayloadManifestEntry {
    uint32_t index = 0;
    std::string virtualName;
    std::string originalFilename;
    std::string extension;
    std::string payloadType;
    std::string arguments;
    std::string fileVersion;
    std::string fileDescription;
    std::string dllEntryPoint;
    bool waitForExit = true;
    bool extractOnly = false;

    uint64_t originalSize = 0;
    uint64_t compressedSize = 0;
    uint64_t storedSize = 0;
    CompressionAlgo compression = CompressionAlgo::Balanced;
    bool encrypted = true;
    Sha256Digest sha256Plaintext{};
    Sha256Digest sha256Ciphertext{};
    std::vector<ChunkFrameInfo> chunks;

    Json toJson() const;
    static Expected<PayloadManifestEntry> fromJson(const Json& j);
};

struct PackageManifest {
    uint32_t formatVersion = 2;
    uint32_t packageVersion = 1;
    std::string buildId;
    std::string buildTimestamp;
    LaunchMode launchMode = LaunchMode::Simultaneous;
    WorkingDirMode workingDirMode = WorkingDirMode::TempWorkspace;
    bool singleInstance = false;
    bool randomizeStagingPaths = true;
    std::string mutexName;
    std::map<std::string, std::string> customEnvVars;
    uint32_t protectionFlags = 0;
    uint32_t runtimeCheckMode = 1;
    uint64_t codeSectionHash64 = 0;
    uint64_t rsrcSectionHash64 = 0;
    ProtectionConfig protectionPolicy;
    Sha256Digest protectionPolicySha256{};
    std::vector<PayloadManifestEntry> payloads;

    Json toJson() const;
    static Expected<PackageManifest> fromJson(const Json& j);
};

struct PackageBuildOptions {
    uint32_t packageVersion = 1;
    std::string buildId;
    std::string buildTimestamp;
    LaunchMode launchMode = LaunchMode::Simultaneous;
    WorkingDirMode workingDirMode = WorkingDirMode::TempWorkspace;
    bool singleInstance = false;
    bool randomizeStagingPaths = true;
    std::string mutexName;
    std::map<std::string, std::string> customEnvVars;
    uint64_t codeSectionHash64 = 0;
    uint64_t rsrcSectionHash64 = 0;
    CompressionAlgo compression = CompressionAlgo::Balanced;
    uint32_t protectionFlags =
        ProtPayloadEncryption | ProtPerBuildKey | ProtManifestIntegrity |
        ProtCompression | ProtCustomVm | ProtRuntimeIntegrity |
        ProtSecureMemory | ProtPeAnalysis | ProtAutomaticCleanup |
        ProtDependencyValidation | ProtRuntimeErrorProtect | ProtEncryptManifest;
    uint32_t runtimeCheckMode = 1;
    ProtectionConfig protectionPolicy;
    KeyProtectionMode keyMode = KeyProtectionMode::StandardEnvelope;
    std::string passphrase;
    size_t chunkSizeBytes = 4 * 1024 * 1024; // 4 MiB streaming chunks
};

struct ParsedPackageView {
    uint32_t formatVersion = 2;
    uint32_t packageVersion = 1;
    uint32_t protectionFlags = 0;
    bool manifestEncrypted = false;
    bool noncesUnique = true;
    Sha256Digest manifestSha256{};
    KeyEnvelope keyEnvelope;
    VmContainer vmContainer;
    PackageManifest manifest;
    std::vector<uint8_t> rawContainer; // Kept for zero-copy chunk offsets
};

class PackageFormat {
public:
    static constexpr uint32_t kMagic = 0x474B5044; // "DPKG"
    static constexpr uint32_t kFormatVersion = 2;

    using ProgressCb = std::function<void(int percent, const std::string& stage)>;

    // Builds the complete binary DPKG container (streaming files in chunks) ready for embedding in .dpvm section.
    static Expected<std::vector<uint8_t>> buildContainer(
        const std::vector<PayloadInputSpec>& inputs,
        const PackageBuildOptions& opts,
        KeyManager& keyMgr,
        PackageManifest& outManifest,
        std::atomic<bool>* cancelFlag = nullptr,
        ProgressCb progressCb = nullptr);

    // Parses & cryptographically verifies header, key envelope, manifest, and VM container.
    static Expected<ParsedPackageView> parseAndVerifyContainer(
        std::vector<uint8_t> rawContainer,
        KeyManager& keyMgr,
        const std::string& passphrase = "");

    // Extracts & verifies a single payload into an RAII SecureBuffer (decrypting & decompressing chunk-by-chunk).
    static Expected<SecureBuffer> extractPayloadToMemory(
        const ParsedPackageView& pkg,
        uint32_t payloadIndex,
        const KeyManager& keyMgr);

    // Streams a single payload directly to a safe target file path while verifying chunk auth tags and SHA-256.
    static Result extractPayloadToFile(
        const ParsedPackageView& pkg,
        uint32_t payloadIndex,
        const KeyManager& keyMgr,
        const std::filesystem::path& outputPath);
};

} // namespace dp
