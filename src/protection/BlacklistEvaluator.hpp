#pragma once

#include "protection/ProtectionTypes.hpp"
#include <map>
#include <set>
#include <string>
#include <vector>

namespace dp {

struct BlacklistSnapshot {
    std::string username;
    std::string computerName;
    std::set<std::string> runningProcesses; // lowercase basenames
    std::map<std::string, std::string> envVars;
    // Optional overrides for deterministic unit testing (if non-empty, used instead of live filesystem/registry)
    bool useLiveOsLookups = true;
    std::set<std::string> existingPaths;
    std::set<std::string> existingRegistryKeys;
};

class BlacklistEvaluator {
public:
    static BlacklistSnapshot collectLiveSnapshot();
    static ModuleAssessmentResult evaluate(const BlacklistConfig& cfg, const BlacklistSnapshot& snap);
    static ModuleAssessmentResult evaluateLive(const BlacklistConfig& cfg) {
        return evaluate(cfg, collectLiveSnapshot());
    }
};

} // namespace dp
