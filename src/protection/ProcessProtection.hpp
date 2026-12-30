#pragma once

#include "core/Json.hpp"
#include "protection/ProcessAccessAudit.hpp"
#include "protection/ProcessSecurityPolicy.hpp"
#include "protection/ProtectionTypes.hpp"

#include <cstdint>
#include <filesystem>
#include <string>

namespace dp {

struct ProcessIdentity {
    uint32_t pid = 0;
    uint64_t creationTime100ns = 0; // FILETIME as 64-bit integer to prevent PID reuse spoofing
    std::string creationTimestampIso;
    std::string executablePath;
    std::string executableName;
    std::string imageSha256;
    std::string signatureStatus = "unchecked";
    uint32_t parentPid = 0;
    uint32_t sessionId = 0;
    std::string userSid;
    std::string architecture;
    bool isElevated = false;
    std::string lifecycleState = "running"; // "initializing", "running", "exited", "terminated_unexpectedly"

    Json toJson() const;
};

struct ProcessProtectionSnapshot {
    ProcessIdentity identity;
    ProcessAccessAuditReport accessAudit;
    bool memoryIntegrityOk = true;
    bool moduleIntegrityOk = true;
    bool executableIntegrityOk = true;
    std::string protectionStatus = "inactive";
    std::string lastVerification;

    Json toJson() const;
};

// RAII holder for user-mode SECURITY_ATTRIBUTES passed into CreateProcessW
// so child process DACL is applied atomically before the child executes its first instruction.
class ChildSecurityAttributes {
public:
    ChildSecurityAttributes() = default;
    ~ChildSecurityAttributes();
    ChildSecurityAttributes(const ChildSecurityAttributes&) = delete;
    ChildSecurityAttributes& operator=(const ChildSecurityAttributes&) = delete;

    bool initializeSafeUserMode();
    void* securityAttributesPtr() noexcept { return valid_ ? saStorage_ : nullptr; }
    bool valid() const noexcept { return valid_; }

private:
    bool valid_ = false;
    void* acl_ = nullptr;
    void* sdStorage_ = nullptr;
    void* saStorage_ = nullptr;
    std::vector<uint8_t> tokenBuf_;
};

class ProcessProtection {
public:
    // Captures verified ProcessIdentity for current process (or given HANDLE with PROCESS_QUERY_LIMITED_INFORMATION).
    static ProcessIdentity captureIdentity(void* processHandle = nullptr, bool computeFileSha256 = true);

    // Strictly compares PID + CreationTime + ExecutablePath so PID reuse is always detected.
    static bool verifyIdentityMatch(const ProcessIdentity& expected, const ProcessIdentity& actual);

    // Captures full live snapshot (identity + DACL/handle audit + memory/module/exe integrity).
    static ProcessProtectionSnapshot captureLiveSnapshot(
        const ProcessProtectionConfig& cfg,
        const std::filesystem::path& exePathOverride = {});

    // Multi-signal tamper assessment; publishes Process* events on ProtectionEventBus when enabled.
    static ModuleAssessmentResult evaluateLive(
        const ProcessProtectionConfig& cfg,
        const std::filesystem::path& exePathOverride = {},
        const ProcessIdentity* expectedIdentity = nullptr);
};

} // namespace dp
