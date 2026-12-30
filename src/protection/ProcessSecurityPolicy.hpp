#pragma once

#include "core/Json.hpp"
#include "core/Result.hpp"

#include <string>

namespace dp {

struct ProcessProtectionConfig {
    bool enabled = false;
    std::string mode = "audit"; // "disabled", "audit", "warn", "enforce"
    bool identityValidation = true;
    bool handleSecurityAudit = true;
    bool memoryIntegrity = true;
    bool moduleIntegrity = true;
    bool executableIntegrity = true;
    bool applyRestrictedDacl = false; // User-mode DACL hardening (never breaks owner/SYSTEM/Admin)
    std::string childProcessPolicy = "inherit"; // "inherit", "audit", "disabled"
    bool eventReporting = true;

    Json toJson() const;
    static Expected<ProcessProtectionConfig> fromJsonStrict(const Json& j);
};

struct ChildProcessProtectionConfig {
    bool enabled = false;
    bool inheritParentPolicy = true;
    bool identityValidation = true;
    bool executableIntegrity = true;
    bool memoryIntegrity = true;
    bool moduleIntegrity = true;
    bool lifecycleMonitoring = true;
    bool unexpectedTerminationDetection = true;

    Json toJson() const;
    static Expected<ChildProcessProtectionConfig> fromJsonStrict(const Json& j);
};

} // namespace dp
