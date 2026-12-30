#pragma once

#include "core/Json.hpp"
#include "protection/ProtectionTypes.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace dp {

struct ProcessAccessEntry {
    std::string handleType;           // "ProcessDaclAce", "StandardHandle"
    std::string trusteeSid;
    std::string accessCategory;       // "owner_full", "system_or_admin", "restricted_query", "broad_non_owner"
    uint32_t accessMask = 0;
    std::vector<std::string> classifiedRights; // PROCESS_VM_READ, PROCESS_VM_WRITE, etc.
    std::string verificationStatus;   // "verified", "warning", "unavailable"
    std::string auditTimestamp;

    Json toJson() const;
};

struct ProcessAccessAuditReport {
    bool daclPresent = false;
    bool broadNonOwnerAccessDetected = false;
    bool restrictedDaclApplied = false;
    uint32_t openHandleCount = 0;
    uint32_t inheritableStdHandleCount = 0;
    std::string ownerSid;
    std::string auditTimestamp;
    std::vector<ProcessAccessEntry> entries;

    Json toJson() const;
};

class ProcessAccessAudit {
public:
    static std::vector<std::string> classifyProcessAccessMask(uint32_t mask);

    // Audits current process (or specified handle with READ_CONTROL) DACL, owner SID,
    // handle count, and standard handle inheritance flags using supported user-mode Win32 APIs.
    static ProcessAccessAuditReport auditProcessHandle(void* processHandle = nullptr);

    // Applies a safe user-mode restricted DACL on the current process:
    // Preserves full access for current user owner SID, NT AUTHORITY\SYSTEM, and BUILTIN\Administrators;
    // removes broad non-owner write/VM rights while keeping compatibility with OS/AV/IPC.
    // Note: Cannot block Administrators with SeDebugPrivilege or kernel-mode callers.
    static Result applySafeUserModeDacl(void* processHandle = nullptr);
};

} // namespace dp
