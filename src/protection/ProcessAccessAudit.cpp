#include "protection/ProcessAccessAudit.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <AclAPI.h>
#include <sddl.h>

namespace dp {

namespace {

std::string sidToString(PSID sid) {
    if (!sid || !IsValidSid(sid)) return "unknown";
    LPWSTR str = nullptr;
    if (!ConvertSidToStringSidW(sid, &str) || !str) return "unknown";
    std::string out = wideToUtf8(str);
    LocalFree(str);
    return out;
}

bool isSystemOrAdminSid(PSID sid) {
    if (!sid || !IsValidSid(sid)) return false;
    return IsWellKnownSid(sid, WinLocalSystemSid) ||
           IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
           IsWellKnownSid(sid, WinCreatorOwnerSid);
}

} // namespace

Json ProcessAccessEntry::toJson() const {
    Json j = Json::object();
    j["handleType"] = handleType;
    j["trusteeSid"] = trusteeSid;
    j["accessCategory"] = accessCategory;
    j["accessMask"] = static_cast<int64_t>(accessMask);
    Json r = Json::array();
    for (const auto& s : classifiedRights) r.push_back(s);
    j["classifiedRights"] = std::move(r);
    j["verificationStatus"] = verificationStatus;
    j["auditTimestamp"] = auditTimestamp;
    return j;
}

Json ProcessAccessAuditReport::toJson() const {
    Json j = Json::object();
    j["daclPresent"] = daclPresent;
    j["broadNonOwnerAccessDetected"] = broadNonOwnerAccessDetected;
    j["restrictedDaclApplied"] = restrictedDaclApplied;
    j["openHandleCount"] = static_cast<int64_t>(openHandleCount);
    j["inheritableStdHandleCount"] = static_cast<int64_t>(inheritableStdHandleCount);
    j["ownerSid"] = ownerSid;
    j["auditTimestamp"] = auditTimestamp;
    Json arr = Json::array();
    for (const auto& e : entries) arr.push_back(e.toJson());
    j["entries"] = std::move(arr);
    return j;
}

std::vector<std::string> ProcessAccessAudit::classifyProcessAccessMask(uint32_t mask) {
    std::vector<std::string> out;
    if ((mask & PROCESS_ALL_ACCESS) == PROCESS_ALL_ACCESS) {
        out.push_back("PROCESS_ALL_ACCESS");
    }
    if (mask & PROCESS_VM_READ) out.push_back("PROCESS_VM_READ");
    if (mask & PROCESS_VM_WRITE) out.push_back("PROCESS_VM_WRITE");
    if (mask & PROCESS_VM_OPERATION) out.push_back("PROCESS_VM_OPERATION");
    if (mask & PROCESS_CREATE_THREAD) out.push_back("PROCESS_CREATE_THREAD");
    if (mask & PROCESS_DUP_HANDLE) out.push_back("PROCESS_DUP_HANDLE");
    if (mask & PROCESS_SUSPEND_RESUME) out.push_back("PROCESS_SUSPEND_RESUME");
    if (mask & PROCESS_TERMINATE) out.push_back("PROCESS_TERMINATE");
    if (mask & PROCESS_QUERY_LIMITED_INFORMATION) out.push_back("PROCESS_QUERY_LIMITED_INFORMATION");
    if (mask & SYNCHRONIZE) out.push_back("SYNCHRONIZE");
    return out;
}

ProcessAccessAuditReport ProcessAccessAudit::auditProcessHandle(void* processHandle) {
    ProcessAccessAuditReport rep;
    rep.auditTimestamp = currentUtcTimestampIso();
    HANDLE hProc = processHandle ? static_cast<HANDLE>(processHandle) : GetCurrentProcess();

    DWORD hCount = 0;
    if (GetProcessHandleCount(hProc, &hCount)) {
        rep.openHandleCount = hCount;
    }

    // Check standard handles for unintended inheritance flags (only for current process)
    if (hProc == GetCurrentProcess()) {
        const DWORD stdIds[] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
        for (DWORD id : stdIds) {
            HANDLE sh = GetStdHandle(id);
            if (sh && sh != INVALID_HANDLE_VALUE) {
                DWORD flags = 0;
                if (GetHandleInformation(sh, &flags) && (flags & HANDLE_FLAG_INHERIT)) {
                    ++rep.inheritableStdHandleCount;
                }
            }
        }
    }

    PSID pOwner = nullptr;
    PACL pDacl = nullptr;
    PSECURITY_DESCRIPTOR pSd = nullptr;
    DWORD st = GetSecurityInfo(hProc, SE_KERNEL_OBJECT,
                               OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                               &pOwner, nullptr, &pDacl, nullptr, &pSd);
    if (st == ERROR_SUCCESS) {
        rep.ownerSid = sidToString(pOwner);
        rep.daclPresent = (pDacl != nullptr);
        if (pDacl) {
            ACL_SIZE_INFORMATION aclInfo{};
            if (GetAclInformation(pDacl, &aclInfo, sizeof(aclInfo), AclSizeInformation)) {
                constexpr DWORD kSensitiveMask = PROCESS_VM_READ | PROCESS_VM_WRITE |
                                                 PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD |
                                                 PROCESS_DUP_HANDLE | PROCESS_SUSPEND_RESUME;
                for (DWORD i = 0; i < aclInfo.AceCount; ++i) {
                    LPVOID pAce = nullptr;
                    if (!GetAce(pDacl, i, &pAce) || !pAce) continue;
                    auto* hdr = static_cast<ACE_HEADER*>(pAce);
                    if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE) continue;
                    auto* allowed = static_cast<ACCESS_ALLOWED_ACE*>(pAce);
                    PSID trustee = reinterpret_cast<PSID>(&allowed->SidStart);

                    ProcessAccessEntry entry;
                    entry.handleType = "ProcessDaclAce";
                    entry.trusteeSid = sidToString(trustee);
                    entry.accessMask = allowed->Mask;
                    entry.classifiedRights = classifyProcessAccessMask(allowed->Mask);
                    entry.auditTimestamp = rep.auditTimestamp;

                    bool isOwner = (pOwner && EqualSid(pOwner, trustee));
                    bool isSysAdm = isSystemOrAdminSid(trustee);
                    bool hasSensitive = (allowed->Mask & kSensitiveMask) != 0;

                    if (isOwner) {
                        entry.accessCategory = "owner_full";
                        entry.verificationStatus = "verified";
                    } else if (isSysAdm) {
                        entry.accessCategory = "system_or_admin";
                        entry.verificationStatus = "verified";
                    } else if (hasSensitive) {
                        entry.accessCategory = "broad_non_owner";
                        entry.verificationStatus = "warning";
                        rep.broadNonOwnerAccessDetected = true;
                    } else {
                        entry.accessCategory = "restricted_query";
                        entry.verificationStatus = "verified";
                    }
                    rep.entries.push_back(std::move(entry));
                }
            }
        }
        if (pSd) LocalFree(pSd);
    }
    return rep;
}

Result ProcessAccessAudit::applySafeUserModeDacl(void* processHandle) {
    HANDLE hProc = processHandle ? static_cast<HANDLE>(processHandle) : GetCurrentProcess();

    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) {
        return Result::Fail("OpenProcessToken failed", static_cast<int>(GetLastError()));
    }
    DWORD needed = 0;
    GetTokenInformation(hTok, TokenUser, nullptr, 0, &needed);
    if (needed == 0) {
        CloseHandle(hTok);
        return Result::Fail("Failed querying TokenUser size");
    }
    std::vector<uint8_t> tokBuf(needed);
    if (!GetTokenInformation(hTok, TokenUser, tokBuf.data(), needed, &needed)) {
        CloseHandle(hTok);
        return Result::Fail("GetTokenInformation(TokenUser) failed");
    }
    CloseHandle(hTok);
    PSID userSid = reinterpret_cast<TOKEN_USER*>(tokBuf.data())->User.Sid;

    BYTE sysSidBuf[SECURITY_MAX_SID_SIZE]{};
    DWORD sysSidSz = sizeof(sysSidBuf);
    CreateWellKnownSid(WinLocalSystemSid, nullptr, sysSidBuf, &sysSidSz);

    BYTE admSidBuf[SECURITY_MAX_SID_SIZE]{};
    DWORD admSidSz = sizeof(admSidBuf);
    CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admSidBuf, &admSidSz);

    // Grant full access to current user owner + SYSTEM + Administrators (preserves OS/AV/IPC compatibility),
    // excluding broad Everyone/Users write or VM manipulation rights.
    EXPLICIT_ACCESSW ea[3]{};
    ea[0].grfAccessPermissions = PROCESS_ALL_ACCESS;
    ea[0].grfAccessMode = SET_ACCESS;
    ea[0].grfInheritance = NO_INHERITANCE;
    ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[0].Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea[0].Trustee.ptstrName = reinterpret_cast<LPWSTR>(userSid);

    ea[1].grfAccessPermissions = PROCESS_ALL_ACCESS;
    ea[1].grfAccessMode = SET_ACCESS;
    ea[1].grfInheritance = NO_INHERITANCE;
    ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea[1].Trustee.ptstrName = reinterpret_cast<LPWSTR>(sysSidBuf);

    ea[2].grfAccessPermissions = PROCESS_ALL_ACCESS;
    ea[2].grfAccessMode = SET_ACCESS;
    ea[2].grfInheritance = NO_INHERITANCE;
    ea[2].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[2].Trustee.TrusteeType = TRUSTEE_IS_ALIAS;
    ea[2].Trustee.ptstrName = reinterpret_cast<LPWSTR>(admSidBuf);

    PACL newDacl = nullptr;
    DWORD err = SetEntriesInAclW(3, ea, nullptr, &newDacl);
    if (err != ERROR_SUCCESS || !newDacl) {
        return Result::Fail("SetEntriesInAclW failed", static_cast<int>(err));
    }

    DWORD setErr = SetSecurityInfo(
        hProc, SE_KERNEL_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, newDacl, nullptr);
    LocalFree(newDacl);
    if (setErr != ERROR_SUCCESS) {
        return Result::Fail("SetSecurityInfo(DACL) failed", static_cast<int>(setErr));
    }
    return Result::Ok();
}

} // namespace dp
