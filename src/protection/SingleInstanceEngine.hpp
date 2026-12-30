#pragma once

#include "protection/ProtectionTypes.hpp"
#include <cstdint>
#include <string>

namespace dp {

enum class InstanceScopeMode : uint8_t {
    Unlimited = 0,
    PerUser = 1,
    PerSession = 2,
    SystemWide = 3,
    CustomLimit = 4
};

const char* instanceScopeName(InstanceScopeMode m);
Expected<InstanceScopeMode> instanceScopeFromName(const std::string& s);

enum class DuplicateInstanceAction : uint8_t {
    BlockNew = 0,
    NotifyExisting = 1,
    ActivateExistingWindow = 2,
    ExitSilently = 3,
    DisplayCustomMessage = 4
};

const char* duplicateActionName(DuplicateInstanceAction a);
Expected<DuplicateInstanceAction> duplicateActionFromName(const std::string& s);

struct InstancePolicyConfig {
    InstanceScopeMode scope = InstanceScopeMode::Unlimited;
    uint32_t maxInstances = 1; // Used when scope == CustomLimit (1..64)
    std::string instanceIdentity; // Custom identity key; falls back to buildId
    DuplicateInstanceAction duplicateAction = DuplicateInstanceAction::BlockNew;
    std::string customMessage = "Another instance of this application is already running.";
    bool enableStaleRecovery = true;
};

struct InstanceAcquireResult {
    bool acquired = true;
    bool duplicateDetected = false;
    bool exitSilently = false;
    bool existingNotified = false;
    bool existingActivated = false;
    uint32_t activeSlot = 0;
    uint32_t estimatedActiveCount = 1;
    uint32_t existingOwnerPid = 0;
    std::string instanceId;
    std::string message;
};

class InstanceLease {
public:
    InstanceLease() = default;
    ~InstanceLease();
    InstanceLease(const InstanceLease&) = delete;
    InstanceLease& operator=(const InstanceLease&) = delete;
    InstanceLease(InstanceLease&& other) noexcept;
    InstanceLease& operator=(InstanceLease&& other) noexcept;

    void release() noexcept;
    bool valid() const noexcept { return mutexHandle_ != nullptr; }

private:
    friend class SingleInstanceEngine;
    void* mutexHandle_ = nullptr;
    void* mappingHandle_ = nullptr;
    void* notifyEventHandle_ = nullptr;
};

class SingleInstanceEngine {
public:
    static InstanceAcquireResult acquire(
        const InstancePolicyConfig& cfg,
        const std::string& fallbackIdentity,
        InstanceLease& outLease);
};

} // namespace dp
