#pragma once

#include "core/Json.hpp"
#include "protection/ProcessProtection.hpp"
#include "protection/ProcessSecurityPolicy.hpp"

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <vector>

namespace dp {

struct ChildProcessRecord {
    size_t slotIndex = 0;
    std::string label; // e.g. virtualName
    ProcessIdentity identity;
    std::string policyId;
    std::string protectionStatus = "pending"; // "protected", "audited", "disabled", "policy_violation", "failed"
    std::string integrityStatus = "pending";  // "Valid", "Modified", "IdentityMismatch", "Unavailable"
    std::string runtimeStatus = "starting";   // "starting", "running", "exited", "terminated_unexpectedly", "launch_failed"
    std::string lastVerification;
    uint32_t exitCode = 0;
    bool unexpectedTermination = false;

    Json toJson() const;
};

class ChildProcessProtectionManager {
public:
    static ChildProcessProtectionManager& globalInstance();

    void reset(const ChildProcessProtectionConfig& cfg, const std::string& policyId);

    // Registers a newly created child process (verifying PID + creation time + executable identity).
    // Emits ChildProcessCreated, ChildProcessRegistered, and ChildProcessIntegrityVerified/Mismatch.
    ChildProcessRecord registerChild(
        size_t slotIndex,
        const std::string& label,
        void* processHandle,
        uint32_t pid,
        const std::filesystem::path& expectedExePath = {});

    // Verifies an active child handle still matches its registered (PID, creationTime, path) — catches PID reuse.
    bool verifyChildIdentity(size_t slotIndex, void* processHandle);

    // Records child exit and classifies normal exit vs unexpected termination.
    void recordChildExit(size_t slotIndex, uint32_t exitCode, bool expectedCleanExit = true);

    // Records a launch failure cleanly.
    void recordLaunchFailure(size_t slotIndex, const std::string& label, const std::string& reason);

    std::vector<ChildProcessRecord> snapshotRecords() const;

private:
    mutable std::mutex mu_;
    ChildProcessProtectionConfig cfg_;
    std::string policyId_;
    std::vector<ChildProcessRecord> records_;
};

} // namespace dp
