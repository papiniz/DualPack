#pragma once

#include "core/Result.hpp"
#include "core/Json.hpp"
#include "protection/ProtectionTypes.hpp"

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace dp {

struct KernelDriverHostEnv {
    bool isElevated = false;
    bool testSigningEnabled = false;
    bool driverBinaryExists = false;
    std::string resolvedDriverPath;
    bool driverBinarySigned = false;
    std::string signatureDetail;
    std::string serviceState = "NotInstalled";
    bool deviceReachable = false;

    Json toJson() const;
};

struct KernelDriverLiveStatus {
    bool connected = false;
    uint32_t abiVersion = 0;
    uint32_t activeCallbacks = 0;
    uint32_t mode = 0;
    uint32_t policyFlags = 0;
    uint32_t protectedPidCount = 0;
    uint32_t queuedEventCount = 0;
    uint64_t blockedHandleCount = 0;
    uint64_t auditedHandleCount = 0;
    uint64_t autoProtectedChildCount = 0;
    uint64_t imageLoadAuditCount = 0;
    uint64_t droppedEventCount = 0;
    std::string error;

    Json toJson() const;
};

class KernelDriverClient {
public:
    static KernelDriverClient& globalInstance();

    static std::string resolveDriverPath(const std::string& customPath = {});
    static KernelDriverHostEnv queryHostEnvironment(const std::string& customPath = {});

    void setRuntimeDriverPathOverride(const std::string& path);
    std::string runtimeDriverPathOverride() const;

    Result connect();
    void disconnect();
    bool isConnected() const;

    Expected<std::string> installAndStartService(const std::string& customPath = {});
    Expected<std::string> stopAndUninstallService();

    Result applyPolicy(const KernelDriverPolicyConfig& cfg);
    Result registerPid(uint32_t pid, uint64_t creationTime, uint32_t role);
    Result unregisterPid(uint32_t pid);
    Result clearPids();

    KernelDriverLiveStatus queryStatus();
    Json pollAndPublishEvents();

    ModuleAssessmentResult evaluatePolicy(const KernelDriverPolicyConfig& cfg);

private:
    KernelDriverClient() = default;
    ~KernelDriverClient();
    KernelDriverClient(const KernelDriverClient&) = delete;
    KernelDriverClient& operator=(const KernelDriverClient&) = delete;

    mutable std::mutex mutex_;
    void* deviceHandle_ = nullptr; // HANDLE (INVALID_HANDLE_VALUE / nullptr)
    std::string runtimeDriverPathOverride_;
};

} // namespace dp
