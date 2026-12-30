#include "protection/SingleInstanceEngine.hpp"
#include "core/Paths.hpp"
#include "crypto/CryptoEngine.hpp"

#include <Windows.h>
#include <AclAPI.h>
#include <sddl.h>
#include <algorithm>
#include <cstring>

namespace dp {

namespace {

struct SlotStateBlock {
    uint32_t magic;
    DWORD ownerPid;
    DWORD sessionId;
};
constexpr uint32_t kSlotMagic = 0x534C4F54UL; // 'SLOT'

bool isProcessAlive(DWORD pid) {
    if (pid == 0) return false;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    DWORD code = 0;
    bool alive = GetExitCodeProcess(h, &code) && (code == STILL_ACTIVE);
    CloseHandle(h);
    return alive;
}

bool activateWindowForPid(DWORD targetPid) {
    if (targetPid == 0) return false;
    struct FindCtx {
        DWORD pid;
        HWND found = nullptr;
    } ctx{targetPid, nullptr};

    EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        auto* c = reinterpret_cast<FindCtx*>(lp);
        DWORD pid = 0;
        GetWindowThreadProcessId(hwnd, &pid);
        if (pid == c->pid && IsWindowVisible(hwnd) && GetWindow(hwnd, GW_OWNER) == nullptr) {
            c->found = hwnd;
            return FALSE;
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));

    if (ctx.found) {
        ShowWindow(ctx.found, SW_RESTORE);
        SetForegroundWindow(ctx.found);
        return true;
    }
    return false;
}

std::string getCurrentUserSidHash() {
    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) return "user";
    DWORD needed = 0;
    GetTokenInformation(hTok, TokenUser, nullptr, 0, &needed);
    std::string out = "user";
    if (needed > 0) {
        std::vector<uint8_t> buf(needed);
        if (GetTokenInformation(hTok, TokenUser, buf.data(), needed, &needed)) {
            auto* tu = reinterpret_cast<TOKEN_USER*>(buf.data());
            LPWSTR sidStr = nullptr;
            if (ConvertSidToStringSidW(tu->User.Sid, &sidStr) && sidStr) {
                std::string s = wideToUtf8(sidStr);
                auto h = CryptoEngine::sha256(reinterpret_cast<const uint8_t*>(s.data()), s.size());
                if (h) out = CryptoEngine::toHex(h.value.data(), 6);
                LocalFree(sidStr);
            }
        }
    }
    CloseHandle(hTok);
    return out;
}

bool buildCurrentUserOnlySd(SECURITY_DESCRIPTOR& sd, PACL& outAcl, std::vector<uint8_t>& tokBuf) {
    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) return false;
    DWORD needed = 0;
    GetTokenInformation(hTok, TokenUser, nullptr, 0, &needed);
    if (needed == 0) {
        CloseHandle(hTok);
        return false;
    }
    tokBuf.resize(needed);
    if (!GetTokenInformation(hTok, TokenUser, tokBuf.data(), needed, &needed)) {
        CloseHandle(hTok);
        return false;
    }
    CloseHandle(hTok);

    auto* tu = reinterpret_cast<TOKEN_USER*>(tokBuf.data());
    EXPLICIT_ACCESSW ea{};
    ea.grfAccessPermissions = GENERIC_ALL;
    ea.grfAccessMode = SET_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(tu->User.Sid);

    if (SetEntriesInAclW(1, &ea, nullptr, &outAcl) != ERROR_SUCCESS) return false;
    if (!InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(&sd, TRUE, outAcl, FALSE)) {
        LocalFree(outAcl);
        outAcl = nullptr;
        return false;
    }
    return true;
}

} // namespace

const char* instanceScopeName(InstanceScopeMode m) {
    switch (m) {
        case InstanceScopeMode::Unlimited: return "unlimited";
        case InstanceScopeMode::PerUser: return "per_user";
        case InstanceScopeMode::PerSession: return "per_session";
        case InstanceScopeMode::SystemWide: return "system_wide";
        case InstanceScopeMode::CustomLimit: return "custom_limit";
    }
    return "unlimited";
}

Expected<InstanceScopeMode> instanceScopeFromName(const std::string& s) {
    if (s == "unlimited") return Expected<InstanceScopeMode>::Ok(InstanceScopeMode::Unlimited);
    if (s == "per_user") return Expected<InstanceScopeMode>::Ok(InstanceScopeMode::PerUser);
    if (s == "per_session") return Expected<InstanceScopeMode>::Ok(InstanceScopeMode::PerSession);
    if (s == "system_wide") return Expected<InstanceScopeMode>::Ok(InstanceScopeMode::SystemWide);
    if (s == "custom_limit") return Expected<InstanceScopeMode>::Ok(InstanceScopeMode::CustomLimit);
    return Expected<InstanceScopeMode>::Fail("Invalid instance scope: " + s);
}

const char* duplicateActionName(DuplicateInstanceAction a) {
    switch (a) {
        case DuplicateInstanceAction::BlockNew: return "block_new";
        case DuplicateInstanceAction::NotifyExisting: return "notify_existing";
        case DuplicateInstanceAction::ActivateExistingWindow: return "activate_existing";
        case DuplicateInstanceAction::ExitSilently: return "exit_silently";
        case DuplicateInstanceAction::DisplayCustomMessage: return "custom_message";
    }
    return "block_new";
}

Expected<DuplicateInstanceAction> duplicateActionFromName(const std::string& s) {
    if (s == "block_new") return Expected<DuplicateInstanceAction>::Ok(DuplicateInstanceAction::BlockNew);
    if (s == "notify_existing") return Expected<DuplicateInstanceAction>::Ok(DuplicateInstanceAction::NotifyExisting);
    if (s == "activate_existing") return Expected<DuplicateInstanceAction>::Ok(DuplicateInstanceAction::ActivateExistingWindow);
    if (s == "exit_silently") return Expected<DuplicateInstanceAction>::Ok(DuplicateInstanceAction::ExitSilently);
    if (s == "custom_message") return Expected<DuplicateInstanceAction>::Ok(DuplicateInstanceAction::DisplayCustomMessage);
    return Expected<DuplicateInstanceAction>::Fail("Invalid duplicate instance action: " + s);
}

InstanceLease::~InstanceLease() { release(); }

InstanceLease::InstanceLease(InstanceLease&& other) noexcept
    : mutexHandle_(other.mutexHandle_),
      mappingHandle_(other.mappingHandle_),
      notifyEventHandle_(other.notifyEventHandle_) {
    other.mutexHandle_ = nullptr;
    other.mappingHandle_ = nullptr;
    other.notifyEventHandle_ = nullptr;
}

InstanceLease& InstanceLease::operator=(InstanceLease&& other) noexcept {
    if (this != &other) {
        release();
        mutexHandle_ = other.mutexHandle_;
        mappingHandle_ = other.mappingHandle_;
        notifyEventHandle_ = other.notifyEventHandle_;
        other.mutexHandle_ = nullptr;
        other.mappingHandle_ = nullptr;
        other.notifyEventHandle_ = nullptr;
    }
    return *this;
}

void InstanceLease::release() noexcept {
    if (notifyEventHandle_) {
        CloseHandle(static_cast<HANDLE>(notifyEventHandle_));
        notifyEventHandle_ = nullptr;
    }
    if (mappingHandle_) {
        CloseHandle(static_cast<HANDLE>(mappingHandle_));
        mappingHandle_ = nullptr;
    }
    if (mutexHandle_) {
        ReleaseMutex(static_cast<HANDLE>(mutexHandle_));
        CloseHandle(static_cast<HANDLE>(mutexHandle_));
        mutexHandle_ = nullptr;
    }
}

InstanceAcquireResult SingleInstanceEngine::acquire(
    const InstancePolicyConfig& cfg,
    const std::string& fallbackIdentity,
    InstanceLease& outLease) {
    outLease.release();
    InstanceAcquireResult res;
    if (cfg.scope == InstanceScopeMode::Unlimited) {
        res.acquired = true;
        res.message = "Unlimited instances permitted";
        return res;
    }

    std::string rawId = cfg.instanceIdentity.empty() ? fallbackIdentity : cfg.instanceIdentity;
    if (rawId.empty()) rawId = "DualPackDefault";
    auto idHash = CryptoEngine::sha256(reinterpret_cast<const uint8_t*>(rawId.data()), rawId.size());
    std::string idHex = idHash ? CryptoEngine::toHex(idHash.value.data(), 8) : "0000000000000000";

    DWORD sessionId = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &sessionId);

    std::string nsPrefix = "Local\\DualPack_";
    if (cfg.scope == InstanceScopeMode::PerUser) {
        nsPrefix = "Local\\DualPack_U_" + getCurrentUserSidHash() + "_";
    } else if (cfg.scope == InstanceScopeMode::PerSession) {
        nsPrefix = "Local\\DualPack_S" + std::to_string(sessionId) + "_";
    } else if (cfg.scope == InstanceScopeMode::SystemWide) {
        nsPrefix = "Global\\DualPack_G_";
    } else if (cfg.scope == InstanceScopeMode::CustomLimit) {
        nsPrefix = "Local\\DualPack_C_" + getCurrentUserSidHash() + "_";
    }

    uint32_t maxSlots = (cfg.scope == InstanceScopeMode::CustomLimit)
        ? std::clamp<uint32_t>(cfg.maxInstances, 1u, 64u)
        : 1u;

    SECURITY_DESCRIPTOR sd{};
    PACL pAcl = nullptr;
    std::vector<uint8_t> tokBuf;
    SECURITY_ATTRIBUTES sa{};
    SECURITY_ATTRIBUTES* pSa = nullptr;
    if (cfg.scope != InstanceScopeMode::SystemWide && buildCurrentUserOnlySd(sd, pAcl, tokBuf)) {
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = &sd;
        sa.bInheritHandle = FALSE;
        pSa = &sa;
    }

    uint32_t activeObserved = 0;
    DWORD firstOwnerPid = 0;
    std::wstring firstNotifyEventName;

    for (uint32_t slot = 0; slot < maxSlots; ++slot) {
        std::string baseName = nsPrefix + idHex + "_" + std::to_string(slot);
        std::wstring wMutex = utf8ToWide(baseName + "_mtx");
        std::wstring wMap = utf8ToWide(baseName + "_map");
        std::wstring wEvt = utf8ToWide(baseName + "_evt");
        if (slot == 0) firstNotifyEventName = wEvt;

        HANDLE hMtx = CreateMutexW(pSa, TRUE, wMutex.c_str());
        if (!hMtx && cfg.scope == InstanceScopeMode::SystemWide && GetLastError() == ERROR_ACCESS_DENIED) {
            // Non-elevated fallback from Global\ to Local\ when SeCreateGlobalPrivilege is absent
            baseName = "Local\\DualPack_G_" + idHex + "_" + std::to_string(slot);
            wMutex = utf8ToWide(baseName + "_mtx");
            wMap = utf8ToWide(baseName + "_map");
            wEvt = utf8ToWide(baseName + "_evt");
            if (slot == 0) firstNotifyEventName = wEvt;
            hMtx = CreateMutexW(nullptr, TRUE, wMutex.c_str());
        }

        if (!hMtx) continue;
        DWORD err = GetLastError();
        bool ownedByUs = (err != ERROR_ALREADY_EXISTS);

        if (!ownedByUs && cfg.enableStaleRecovery) {
            // Only WAIT_ABANDONED indicates a crashed previous owner.
            // If WAIT_OBJECT_0 occurs (e.g. re-entrant same thread), release immediately so the occupied slot is not double-claimed.
            DWORD wr = WaitForSingleObject(hMtx, 0);
            if (wr == WAIT_ABANDONED) {
                ownedByUs = true;
            } else if (wr == WAIT_OBJECT_0) {
                ReleaseMutex(hMtx);
            }
        }

        if (ownedByUs) {
            HANDLE hMap = CreateFileMappingW(INVALID_HANDLE_VALUE, pSa, PAGE_READWRITE, 0, sizeof(SlotStateBlock), wMap.c_str());
            if (hMap) {
                auto* blk = static_cast<SlotStateBlock*>(MapViewOfFile(hMap, FILE_MAP_WRITE, 0, 0, sizeof(SlotStateBlock)));
                if (blk) {
                    blk->magic = kSlotMagic;
                    blk->ownerPid = GetCurrentProcessId();
                    blk->sessionId = sessionId;
                    UnmapViewOfFile(blk);
                }
            }
            HANDLE hEvt = CreateEventW(pSa, FALSE, FALSE, wEvt.c_str());
            outLease.mutexHandle_ = hMtx;
            outLease.mappingHandle_ = hMap;
            outLease.notifyEventHandle_ = hEvt;

            res.acquired = true;
            res.activeSlot = slot;
            res.estimatedActiveCount = activeObserved + 1;
            res.instanceId = baseName;
            res.message = "Acquired instance slot " + std::to_string(slot + 1) + "/" + std::to_string(maxSlots);
            if (pAcl) LocalFree(pAcl);
            return res;
        }

        // Slot is held by another live process — inspect its PID from shared state
        ++activeObserved;
        HANDLE hMapRead = OpenFileMappingW(FILE_MAP_READ, FALSE, wMap.c_str());
        if (hMapRead) {
            auto* blk = static_cast<const SlotStateBlock*>(MapViewOfFile(hMapRead, FILE_MAP_READ, 0, 0, sizeof(SlotStateBlock)));
            if (blk && blk->magic == kSlotMagic && isProcessAlive(blk->ownerPid)) {
                if (firstOwnerPid == 0) firstOwnerPid = blk->ownerPid;
            }
            if (blk) UnmapViewOfFile(blk);
            CloseHandle(hMapRead);
        }
        CloseHandle(hMtx);
    }

    if (pAcl) LocalFree(pAcl);

    // All slots occupied -> apply configured duplicate behavior
    res.acquired = false;
    res.duplicateDetected = true;
    res.estimatedActiveCount = activeObserved;
    res.existingOwnerPid = firstOwnerPid;
    res.instanceId = nsPrefix + idHex;

    if (cfg.duplicateAction == DuplicateInstanceAction::NotifyExisting && !firstNotifyEventName.empty()) {
        HANDLE hEvt = OpenEventW(EVENT_MODIFY_STATE, FALSE, firstNotifyEventName.c_str());
        if (hEvt) {
            SetEvent(hEvt);
            CloseHandle(hEvt);
            res.existingNotified = true;
        }
    } else if (cfg.duplicateAction == DuplicateInstanceAction::ActivateExistingWindow) {
        res.existingActivated = activateWindowForPid(firstOwnerPid);
    } else if (cfg.duplicateAction == DuplicateInstanceAction::ExitSilently) {
        res.exitSilently = true;
    }

    res.message = (cfg.duplicateAction == DuplicateInstanceAction::DisplayCustomMessage && !cfg.customMessage.empty())
        ? cfg.customMessage
        : ("Instance limit reached (" + std::to_string(activeObserved) + "/" + std::to_string(maxSlots) +
           ", scope=" + std::string(instanceScopeName(cfg.scope)) + ")");
    return res;
}

} // namespace dp
