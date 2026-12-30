#pragma once

#include "protection/ProtectionTypes.hpp"
#include <string>
#include <vector>

namespace dp {

struct PlatformFeatureState {
    std::string feature;      // "hvci", "tpm20", "ftpm", "secure_boot", "iommu", "vbs", "memory_integrity"
    bool supported = false;
    bool enabled = false;
    bool verified = false;
    std::string detectionStatus;     // "detected", "not_detected", "unavailable"
    std::string verificationStatus;  // "verified", "unverified", "failed", "not_applicable"
    std::string compatibilityInfo;
    std::string detail;

    Json toJson() const;
};

struct PlatformSecuritySnapshot {
    PlatformFeatureState hvci;
    PlatformFeatureState tpm20;
    PlatformFeatureState ftpm;
    PlatformFeatureState secureBoot;
    PlatformFeatureState iommu;
    PlatformFeatureState vbs;
    PlatformFeatureState memoryIntegrity;
};

class PlatformSecurity {
public:
    // Read-only hardware/OS platform inspection. Never modifies system settings.
    static PlatformSecuritySnapshot collectLiveSnapshot();
    static ModuleAssessmentResult evaluate(const PlatformSecurityConfig& cfg, const PlatformSecuritySnapshot& snap);
    static ModuleAssessmentResult evaluateLive(const PlatformSecurityConfig& cfg) {
        return evaluate(cfg, collectLiveSnapshot());
    }
};

} // namespace dp
