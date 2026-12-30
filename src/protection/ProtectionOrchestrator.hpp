#pragma once

#include "crypto/CryptoEngine.hpp"
#include "protection/ProtectionTypes.hpp"

#include <filesystem>

namespace dp {

class ProtectionOrchestrator {
public:
    static ProtectionAssessmentReport evaluateLive(
        const ProtectionConfig& cfg,
        const std::filesystem::path& exePath = {},
        const Sha256Digest* expectedConfigSha256 = nullptr);
};

} // namespace dp
