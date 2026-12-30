#pragma once

#include "protection/ProtectionTypes.hpp"
#include <cstdint>
#include <string>

namespace dp {

struct InternetRequirementConfig {
    bool enabled = false;
    PolicyAction policy = PolicyAction::Enforce;
    std::string probeUrl = "https://www.msftconnecttest.com/connecttest.txt";
    uint32_t timeoutMs = 4000;
};

struct InternetCheckSnapshot {
    bool reachable = false;
    uint32_t httpStatus = 0;
    std::string detail;
};

class NetworkCheck {
public:
    // Uses WinHTTP with full TLS validation enabled (never ignores cert errors).
    static InternetCheckSnapshot probeLive(const InternetRequirementConfig& cfg);
    static ModuleAssessmentResult evaluate(const InternetRequirementConfig& cfg, const InternetCheckSnapshot& snap);
    static ModuleAssessmentResult evaluateLive(const InternetRequirementConfig& cfg) {
        if (!cfg.enabled) return evaluate(cfg, {});
        return evaluate(cfg, probeLive(cfg));
    }
};

} // namespace dp
