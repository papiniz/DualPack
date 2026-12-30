#pragma once

#include "core/Result.hpp"
#include <Windows.h>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace dp {

struct LaunchResult {
    bool started = false;
    bool exited = false;
    bool timedOut = false;
    bool terminated = false;
    DWORD pid = 0;
    DWORD exitCode = 0;
    uint64_t durationMs = 0;
    std::string state; // "starting", "running", "exited", "failed", "terminated"
    std::string errorMessage;
};

class ProcessManager {
public:
    ProcessManager();
    ~ProcessManager();

    ProcessManager(const ProcessManager&) = delete;
    ProcessManager& operator=(const ProcessManager&) = delete;

    // Launches a child process inside a tracked Job Object and returns its HANDLE + PID.
    // Verifies process readiness (WaitForInputIdle for GUI processes up to startupTimeoutMs).
    Expected<HANDLE> startProcess(
        const std::filesystem::path& executable,
        const std::wstring& arguments,
        const std::filesystem::path& workingDir,
        bool hideConsoleWindow,
        DWORD& outPid,
        DWORD startupTimeoutMs = 2000,
        SECURITY_ATTRIBUTES* processSecAttrs = nullptr,
        std::function<void(HANDLE, DWORD)> onBeforeResume = nullptr);

    static LaunchResult waitForProcess(HANDLE hProcess, DWORD pid, DWORD timeoutMs = INFINITE);
    static std::vector<LaunchResult> waitAllProcesses(const std::vector<std::pair<HANDLE, DWORD>>& procs, DWORD timeoutMs = INFINITE);

    // Attempts graceful WM_CLOSE shutdown on all windows owned by pid before falling back to TerminateProcess.
    static bool gracefulShutdown(HANDLE hProcess, DWORD pid, DWORD graceTimeoutMs = 2000);

    void terminateAllTracked();
    size_t activeCount() const;

private:
    HANDLE hJob_ = nullptr;
    std::vector<HANDLE> handles_;
};

} // namespace dp
