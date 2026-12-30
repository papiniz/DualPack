#include "process/ProcessManager.hpp"
#include "core/Paths.hpp"

#include <algorithm>
#include <chrono>

namespace dp {

namespace {

struct EnumCloseCtx {
    DWORD targetPid = 0;
    bool posted = false;
};

BOOL CALLBACK postCloseToPidWindows(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<EnumCloseCtx*>(lParam);
    DWORD winPid = 0;
    GetWindowThreadProcessId(hwnd, &winPid);
    if (winPid == ctx->targetPid) {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
        ctx->posted = true;
    }
    return TRUE;
}

} // namespace

ProcessManager::ProcessManager() {
    hJob_ = CreateJobObjectW(nullptr, nullptr);
    if (hJob_) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(hJob_, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
    }
}

ProcessManager::~ProcessManager() {
    for (HANDLE h : handles_) {
        if (h) CloseHandle(h);
    }
    handles_.clear();
    if (hJob_) {
        CloseHandle(hJob_);
        hJob_ = nullptr;
    }
}

Expected<HANDLE> ProcessManager::startProcess(
    const std::filesystem::path& executable,
    const std::wstring& arguments,
    const std::filesystem::path& workingDir,
    bool hideConsoleWindow,
    DWORD& outPid,
    DWORD startupTimeoutMs,
    SECURITY_ATTRIBUTES* processSecAttrs,
    std::function<void(HANDLE, DWORD)> onBeforeResume) {
    outPid = 0;
    std::wstring cmdLine = L"\"" + executable.wstring() + L"\"";
    if (!arguments.empty()) {
        cmdLine += L" " + arguments;
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    DWORD creationFlags = CREATE_SUSPENDED;
    if (hideConsoleWindow) {
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        creationFlags |= CREATE_NO_WINDOW;
    }

    PROCESS_INFORMATION pi{};
    std::wstring mutableCmd = cmdLine;
    std::wstring wd = workingDir.empty() ? executable.parent_path().wstring() : workingDir.wstring();

    if (!CreateProcessW(
            executable.c_str(),
            mutableCmd.data(),
            processSecAttrs,
            nullptr,
            FALSE,
            creationFlags,
            nullptr,
            wd.empty() ? nullptr : wd.c_str(),
            &si,
            &pi)) {
        DWORD err = GetLastError();
        return Expected<HANDLE>::Fail("CreateProcessW failed with Win32 error " + std::to_string(err));
    }

    // Apply Job Object & child identity/policy registration atomically BEFORE first instruction runs.
    if (hJob_) {
        AssignProcessToJobObject(hJob_, pi.hProcess);
    }
    if (onBeforeResume) {
        onBeforeResume(pi.hProcess, pi.dwProcessId);
    }
    ResumeThread(pi.hThread);

    // Wait briefly for GUI message queue readiness if applicable; returns immediately for console processes.
    if (!hideConsoleWindow && startupTimeoutMs > 0) {
        WaitForInputIdle(pi.hProcess, std::min<DWORD>(startupTimeoutMs, 250));
    }

    CloseHandle(pi.hThread);
    outPid = pi.dwProcessId;
    handles_.push_back(pi.hProcess);
    return Expected<HANDLE>::Ok(pi.hProcess);
}

LaunchResult ProcessManager::waitForProcess(HANDLE hProcess, DWORD pid, DWORD timeoutMs) {
    auto t0 = std::chrono::steady_clock::now();
    LaunchResult lr;
    lr.started = true;
    lr.pid = pid;
    lr.state = "running";

    DWORD waitRes = WaitForSingleObject(hProcess, timeoutMs);
    lr.durationMs = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());

    if (waitRes == WAIT_OBJECT_0) {
        DWORD code = 0;
        if (GetExitCodeProcess(hProcess, &code)) {
            lr.exited = true;
            lr.exitCode = code;
            lr.state = "exited";
        }
    } else if (waitRes == WAIT_TIMEOUT) {
        lr.timedOut = true;
        lr.state = "running";
        lr.errorMessage = "Process wait timed out";
    } else {
        lr.state = "failed";
        lr.errorMessage = "WaitForSingleObject failed";
    }
    return lr;
}

std::vector<LaunchResult> ProcessManager::waitAllProcesses(const std::vector<std::pair<HANDLE, DWORD>>& procs, DWORD timeoutMs) {
    auto t0 = std::chrono::steady_clock::now();
    std::vector<LaunchResult> results(procs.size());
    if (procs.empty()) return results;

    std::vector<HANDLE> waitHandles;
    waitHandles.reserve(procs.size());
    for (size_t i = 0; i < procs.size(); ++i) {
        results[i].started = true;
        results[i].pid = procs[i].second;
        results[i].state = "running";
        waitHandles.push_back(procs[i].first);
    }

    DWORD waitRes = WaitForMultipleObjects(static_cast<DWORD>(waitHandles.size()), waitHandles.data(), TRUE, timeoutMs);
    uint64_t elapsed = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());

    for (size_t i = 0; i < procs.size(); ++i) {
        results[i].durationMs = elapsed;
        DWORD code = 0;
        if (GetExitCodeProcess(procs[i].first, &code)) {
            if (code != STILL_ACTIVE) {
                results[i].exited = true;
                results[i].exitCode = code;
                results[i].state = "exited";
            } else if (waitRes == WAIT_TIMEOUT) {
                results[i].timedOut = true;
                results[i].state = "running";
                results[i].errorMessage = "Process still active after timeout";
            }
        }
    }
    return results;
}

bool ProcessManager::gracefulShutdown(HANDLE hProcess, DWORD pid, DWORD graceTimeoutMs) {
    if (!hProcess) return false;
    DWORD code = 0;
    if (GetExitCodeProcess(hProcess, &code) && code != STILL_ACTIVE) return true;

    EnumCloseCtx ctx{pid, false};
    EnumWindows(postCloseToPidWindows, reinterpret_cast<LPARAM>(&ctx));
    if (ctx.posted) {
        if (WaitForSingleObject(hProcess, graceTimeoutMs) == WAIT_OBJECT_0) {
            return true;
        }
    }
    return TerminateProcess(hProcess, 1) != FALSE;
}

void ProcessManager::terminateAllTracked() {
    if (hJob_) {
        TerminateJobObject(hJob_, 1);
    }
}

size_t ProcessManager::activeCount() const {
    size_t count = 0;
    for (HANDLE h : handles_) {
        DWORD code = 0;
        if (h && GetExitCodeProcess(h, &code) && code == STILL_ACTIVE) {
            ++count;
        }
    }
    return count;
}

} // namespace dp
