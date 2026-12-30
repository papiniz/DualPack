#pragma once

#include "protection/ProtectionTypes.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace dp {

struct EnvironmentSnapshot {
    uint32_t logicalCores = 0;
    uint64_t totalRamMb = 0;
    uint64_t systemDiskGb = 0;
    uint64_t uptimeSeconds = 0;
    int screenWidth = 0;
    int screenHeight = 0;
    bool hypervisorPresentBit = false;
    std::string hypervisorVendor;    // e.g. "VMwareVMware", "VBoxVBoxVBox", "Microsoft Hv", "KVMKVMKVM"
    std::string biosVendor;
    std::string systemManufacturer;
    std::string systemProductName;
    std::string currentUsername;
    std::vector<std::string> detectedVmDevices;
};

class EnvironmentAssessment {
public:
    static EnvironmentSnapshot collectLiveSnapshot();
    static ModuleAssessmentResult evaluate(const AntiSandboxConfig& cfg, const EnvironmentSnapshot& snap);
    static ModuleAssessmentResult evaluateLive(const AntiSandboxConfig& cfg) {
        return evaluate(cfg, collectLiveSnapshot());
    }
};

} // namespace dp
