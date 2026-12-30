#pragma once

#include "core/SecureBuffer.hpp"
#include "crypto/CryptoEngine.hpp"
#include "protection/MemoryIntegrity.hpp"
#include "protection/ProtectionTypes.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace dp {

struct IntegrityCheckRecord {
    std::string id;
    std::string target;
    IntegrityState state = IntegrityState::Unavailable;
    uint32_t crc32 = 0;
    uint64_t crc64 = 0;
    std::string sha256Hex;
    std::string sha384Hex;
    std::string sha512Hex;
    std::string timestamp;
    std::string detail;

    Json toJson() const;
};

struct IntegrityReport {
    bool overallValid = true;
    std::vector<IntegrityCheckRecord> records;

    Json toJson() const;
};

class IntegrityEngine {
public:
    static uint32_t computeCrc32(const uint8_t* data, size_t size) noexcept;
    static uint64_t computeCrc64(const uint8_t* data, size_t size) noexcept;

    static IntegrityCheckRecord verifyBuffer(
        const std::string& id,
        const std::string& target,
        const uint8_t* data, size_t size,
        bool checkCrc32, uint32_t expectedCrc32,
        bool checkCrc64, uint64_t expectedCrc64,
        bool checkSha256, const Sha256Digest* expectedSha256,
        bool computeSha384 = false,
        bool computeSha512 = false);

    // Incremental streaming file verification (1 MiB chunks, bounded RAM).
    static IntegrityCheckRecord verifyFile(
        const std::string& id,
        const std::filesystem::path& filePath,
        const Sha256Digest* expectedSha256 = nullptr);

    static ModuleAssessmentResult evaluateMemoryAndAntiDumper(
        const AntiDumperConfig& antiDumperCfg,
        const IntegrityEngineConfig& integrityCfg,
        const std::filesystem::path& exePath,
        const ProtectionConfig* configToVerify = nullptr,
        const Sha256Digest* expectedConfigSha256 = nullptr);
};

// Periodic background runtime integrity monitor (graceful shutdown, bounded CPU).
class RuntimeIntegrityMonitor {
public:
    RuntimeIntegrityMonitor() = default;
    ~RuntimeIntegrityMonitor() { stop(); }
    RuntimeIntegrityMonitor(const RuntimeIntegrityMonitor&) = delete;
    RuntimeIntegrityMonitor& operator=(const RuntimeIntegrityMonitor&) = delete;

    void start(const AntiDumperConfig& memCfg, const IntegrityEngineConfig& intCfg);
    void stop();

    uint32_t checkCount() const noexcept { return checksExecuted_.load(); }
    uint32_t failureCount() const noexcept { return failuresDetected_.load(); }

private:
    std::jthread worker_;
    std::atomic<bool> stopFlag_{false};
    std::atomic<uint32_t> checksExecuted_{0};
    std::atomic<uint32_t> failuresDetected_{0};
};

} // namespace dp
