#pragma once

#include "core/Json.hpp"
#include "core/Result.hpp"
#include "packaging/PackageFormat.hpp"
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace dp {

struct PayloadExecStatus {
    uint32_t index = 0;
    std::string virtualName;
    std::string payloadType;
    std::string state = "pending"; // "pending", "starting", "running", "exited", "failed", "terminated"
    bool launched = false;
    bool completed = false;
    uint32_t pid = 0;
    uint32_t exitCode = 0;
    std::string errorMessage;

    Json toJson() const;
};

struct RuntimeExecutionReport {
    bool success = false;
    bool integrityOk = false;
    bool vmVerified = false;
    bool cleanupCompleted = false;
    uint64_t vmCycles = 0;
    std::filesystem::path tempWorkspace;
    std::vector<PayloadExecStatus> payloadStatuses;
    std::string errorMessage;

    Json toJson() const;
};

class RuntimeEngine {
public:
    using MonitorCb = std::function<void(const std::vector<PayloadExecStatus>&)>;

    static RuntimeExecutionReport executeSelf(
        const std::filesystem::path& exePath,
        const std::string& passphrase = "",
        bool silentMode = false,
        MonitorCb monitorCb = nullptr);

    static RuntimeExecutionReport executeBundle(
        const std::filesystem::path& bundleExePath,
        const std::string& passphrase = "",
        bool silentMode = false,
        MonitorCb monitorCb = nullptr);

    static bool secureCleanupDirectory(const std::filesystem::path& dir);
};

} // namespace dp
