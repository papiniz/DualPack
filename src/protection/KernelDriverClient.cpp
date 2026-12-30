#include "protection/KernelDriverClient.hpp"

#include "core/Paths.hpp"
#include "protection/EventBus.hpp"
#include "driver/DualPackProtectorShared.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winternl.h>
#include <wintrust.h>
#include <softpub.h>
#include <filesystem>
#include <sstream>
#include <iomanip>

namespace dp {

namespace {

constexpr ULONG kSystemCodeIntegrityInformation = 0x67;
constexpr ULONG kCodeIntegrityOptionTestSign = 0x00000002;

struct SystemCodeIntegrityInfo {
    ULONG length;
    ULONG codeIntegrityOptions;
};

using NtQuerySystemInformationFn = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);

bool isProcessElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev{};
    DWORD sz = sizeof(elev);
    bool ok = GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &sz) && elev.TokenIsElevated != 0;
    CloseHandle(token);
    return ok;
}

bool isTestSigningEnabled() {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;
    auto fn = reinterpret_cast<NtQuerySystemInformationFn>(
        GetProcAddress(ntdll, "NtQuerySystemInformation"));
    if (!fn) return false;
    SystemCodeIntegrityInfo info{};
    info.length = sizeof(info);
    ULONG retLen = 0;
    if (fn(kSystemCodeIntegrityInformation, &info, sizeof(info), &retLen) == 0) {
        return (info.codeIntegrityOptions & kCodeIntegrityOptionTestSign) != 0;
    }
    return false;
}

bool verifyDriverAuthenticode(const std::wstring& path, std::string& detail) {
    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();

    WINTRUST_DATA wtd{};
    wtd.cbStruct = sizeof(wtd);
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &fileInfo;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_SAFER_FLAG;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &action, &wtd);
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &wtd);

    if (status == ERROR_SUCCESS) {
        detail = "Valid Authenticode signature";
        return true;
    }
    if (status == TRUST_E_NOSIGNATURE) {
        detail = "Unsigned (requires EV/WHQL signature, or test-sign + bcdedit /set testsigning on for local dev)";
    } else if (status == CERT_E_UNTRUSTEDROOT) {
        detail = "Signed with untrusted/test root certificate";
    } else {
        std::ostringstream oss;
        oss << "Signature check returned 0x" << std::hex << static_cast<uint32_t>(status);
        detail = oss.str();
    }
    return false;
}

std::string queryServiceStateString() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        return (GetLastError() == ERROR_ACCESS_DENIED) ? "AccessDenied" : "Unavailable";
    }
    SC_HANDLE svc = OpenServiceW(scm, DP_DRIVER_SERVICE_NAME_W, SERVICE_QUERY_STATUS);
    if (!svc) {
        DWORD err = GetLastError();
        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_DOES_NOT_EXIST) return "NotInstalled";
        if (err == ERROR_ACCESS_DENIED) return "AccessDenied";
        return "Unknown";
    }
    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    std::string state = "Unknown";
    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                             reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
        switch (ssp.dwCurrentState) {
            case SERVICE_RUNNING:          state = "Running"; break;
            case SERVICE_STOPPED:          state = "Stopped"; break;
            case SERVICE_START_PENDING:    state = "StartPending"; break;
            case SERVICE_STOP_PENDING:     state = "StopPending"; break;
            default:                       state = "Other"; break;
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return state;
}

std::string formatHexMask(uint32_t mask) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << std::setw(8) << std::setfill('0') << mask;
    return oss.str();
}

std::string winErrorText(DWORD err) {
    std::ostringstream oss;
    oss << "Win32 error " << err << " (0x" << std::hex << err << ")";
    if (err == ERROR_ACCESS_DENIED) oss << " — Administrator elevation required";
    else if (err == ERROR_INVALID_IMAGE_HASH) oss << " — Driver signature rejected by Windows DSE/HVCI (sign with EV/WHQL or enable test signing)";
    else if (err == ERROR_FILE_NOT_FOUND) oss << " — Driver file or device not found";
    return oss.str();
}

} // namespace

Json KernelDriverHostEnv::toJson() const {
    Json j = Json::object();
    j["is_elevated"] = isElevated;
    j["test_signing_enabled"] = testSigningEnabled;
    j["driver_binary_exists"] = driverBinaryExists;
    j["resolved_driver_path"] = resolvedDriverPath;
    j["driver_binary_signed"] = driverBinarySigned;
    j["signature_detail"] = signatureDetail;
    j["service_state"] = serviceState;
    j["device_reachable"] = deviceReachable;
    return j;
}

Json KernelDriverLiveStatus::toJson() const {
    Json j = Json::object();
    j["connected"] = connected;
    j["abi_version"] = static_cast<int64_t>(abiVersion);
    j["active_callbacks"] = static_cast<int64_t>(activeCallbacks);
    j["ob_callbacks_active"] = (activeCallbacks & DP_KCB_OB_CALLBACKS) != 0;
    j["process_notify_active"] = (activeCallbacks & DP_KCB_PROCESS_NOTIFY) != 0;
    j["image_notify_active"] = (activeCallbacks & DP_KCB_IMAGE_NOTIFY) != 0;
    j["mode"] = static_cast<int64_t>(mode);
    j["policy_flags"] = static_cast<int64_t>(policyFlags);
    j["protected_pid_count"] = static_cast<int64_t>(protectedPidCount);
    j["queued_event_count"] = static_cast<int64_t>(queuedEventCount);
    j["blocked_handle_count"] = static_cast<int64_t>(blockedHandleCount);
    j["audited_handle_count"] = static_cast<int64_t>(auditedHandleCount);
    j["auto_protected_child_count"] = static_cast<int64_t>(autoProtectedChildCount);
    j["image_load_audit_count"] = static_cast<int64_t>(imageLoadAuditCount);
    j["dropped_event_count"] = static_cast<int64_t>(droppedEventCount);
    j["error"] = error;
    return j;
}

KernelDriverClient& KernelDriverClient::globalInstance() {
    static KernelDriverClient inst;
    return inst;
}

KernelDriverClient::~KernelDriverClient() {
    disconnect();
}

void KernelDriverClient::setRuntimeDriverPathOverride(const std::string& path) {
    std::lock_guard<std::mutex> lock(mutex_);
    runtimeDriverPathOverride_ = path;
}

std::string KernelDriverClient::runtimeDriverPathOverride() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtimeDriverPathOverride_;
}

std::string KernelDriverClient::resolveDriverPath(const std::string& customPath) {
    if (!customPath.empty() && customPath != "__dp_kernel_protector.sys") {
        return customPath;
    }
    wchar_t exeBuf[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, exeBuf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::filesystem::path p(exeBuf);
        auto candidate = p.parent_path() / L"DualPackProtector.sys";
        return wideToUtf8(candidate.wstring());
    }
    return "DualPackProtector.sys";
}

KernelDriverHostEnv KernelDriverClient::queryHostEnvironment(const std::string& customPath) {
    KernelDriverHostEnv env;
    env.isElevated = isProcessElevated();
    env.testSigningEnabled = isTestSigningEnabled();
    env.resolvedDriverPath = resolveDriverPath(customPath);
    std::wstring wpath = utf8ToWide(env.resolvedDriverPath);
    std::error_code ec;
    env.driverBinaryExists = std::filesystem::exists(wpath, ec);
    if (env.driverBinaryExists) {
        env.driverBinarySigned = verifyDriverAuthenticode(wpath, env.signatureDetail);
    } else {
        env.signatureDetail = "Driver binary not found on disk";
    }
    env.serviceState = queryServiceStateString();

    HANDLE h = CreateFileW(
        DP_DRIVER_USER_PATH_W,
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        env.deviceReachable = true;
        CloseHandle(h);
    }
    return env;
}

Result KernelDriverClient::connect() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (deviceHandle_ != nullptr && deviceHandle_ != INVALID_HANDLE_VALUE) {
        return Result::Ok();
    }
    HANDLE h = CreateFileW(
        DP_DRIVER_USER_PATH_W,
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return Result::Fail("Unable to open kernel driver device: " + winErrorText(GetLastError()));
    }
    deviceHandle_ = h;
    return Result::Ok();
}

void KernelDriverClient::disconnect() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (deviceHandle_ != nullptr && deviceHandle_ != INVALID_HANDLE_VALUE) {
        CloseHandle(static_cast<HANDLE>(deviceHandle_));
        deviceHandle_ = nullptr;
    }
}

bool KernelDriverClient::isConnected() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return deviceHandle_ != nullptr && deviceHandle_ != INVALID_HANDLE_VALUE;
}

Expected<std::string> KernelDriverClient::installAndStartService(const std::string& customPath) {
    if (!isProcessElevated()) {
        return Expected<std::string>::Fail("Administrator elevation is required to install or start DualPackProtector.sys.");
    }
    std::string resolved = resolveDriverPath(customPath);
    std::wstring wpath = utf8ToWide(resolved);
    std::error_code ec;
    if (!std::filesystem::exists(wpath, ec)) {
        return Expected<std::string>::Fail("DualPackProtector.sys not found at: " + resolved);
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        return Expected<std::string>::Fail("OpenSCManager failed: " + winErrorText(GetLastError()));
    }

    SC_HANDLE svc = OpenServiceW(scm, DP_DRIVER_SERVICE_NAME_W, SERVICE_ALL_ACCESS);
    if (!svc) {
        svc = CreateServiceW(
            scm,
            DP_DRIVER_SERVICE_NAME_W,
            L"DualPack Optional Protection Driver",
            SERVICE_ALL_ACCESS,
            SERVICE_KERNEL_DRIVER,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            wpath.c_str(),
            nullptr,
            nullptr,
            nullptr,
            nullptr,
            nullptr);
        if (!svc) {
            DWORD err = GetLastError();
            CloseServiceHandle(scm);
            return Expected<std::string>::Fail("CreateService failed: " + winErrorText(err));
        }
    } else {
        ChangeServiceConfigW(
            svc,
            SERVICE_KERNEL_DRIVER,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            wpath.c_str(),
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    }

    if (!StartServiceW(svc, 0, nullptr)) {
        DWORD err = GetLastError();
        if (err != ERROR_SERVICE_ALREADY_RUNNING) {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return Expected<std::string>::Fail("StartService failed: " + winErrorText(err));
        }
    }

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    auto conn = connect();
    if (!conn) {
        return Expected<std::string>::Fail("Driver started, but device connect failed: " + conn.message);
    }
    return Expected<std::string>::Ok("DualPackProtector.sys started and connected.");
}

Expected<std::string> KernelDriverClient::stopAndUninstallService() {
    disconnect();
    if (!isProcessElevated()) {
        return Expected<std::string>::Fail("Administrator elevation is required to stop or uninstall DualPackProtector.sys.");
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        return Expected<std::string>::Fail("OpenSCManager failed: " + winErrorText(GetLastError()));
    }

    SC_HANDLE svc = OpenServiceW(scm, DP_DRIVER_SERVICE_NAME_W, SERVICE_ALL_ACCESS);
    if (!svc) {
        DWORD err = GetLastError();
        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_DOES_NOT_EXIST) {
            return Expected<std::string>::Ok("Service is not installed.");
        }
        return Expected<std::string>::Fail("OpenService failed: " + winErrorText(err));
    }

    SERVICE_STATUS ss{};
    ControlService(svc, SERVICE_CONTROL_STOP, &ss);
    DeleteService(svc);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return Expected<std::string>::Ok("DualPackProtector.sys stopped and removed.");
}

Result KernelDriverClient::applyPolicy(const KernelDriverPolicyConfig& cfg) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!deviceHandle_ || deviceHandle_ == INVALID_HANDLE_VALUE) {
        return Result::Fail("Kernel driver not connected.");
    }

    DP_KERNEL_POLICY pol{};
    pol.abiVersion = DP_DRIVER_ABI_VERSION;
    if (!cfg.enabled) {
        pol.mode = DP_KMODE_DISABLED;
    } else if (cfg.policy == PolicyAction::Enforce || cfg.policy == PolicyAction::Terminate) {
        pol.mode = DP_KMODE_ENFORCE;
    } else {
        pol.mode = DP_KMODE_AUDIT;
    }

    pol.flags = 0;
    if (cfg.stripProcessHandles)   pol.flags |= DP_KFLAG_STRIP_PROCESS_HANDLES;
    if (cfg.stripThreadHandles)    pol.flags |= DP_KFLAG_STRIP_THREAD_HANDLES;
    if (cfg.protectChildProcesses) pol.flags |= DP_KFLAG_PROTECT_CHILD_PROCS;
    if (cfg.auditImageLoads)       pol.flags |= DP_KFLAG_AUDIT_IMAGE_LOADS;
    if (cfg.allowSystemPeers)      pol.flags |= DP_KFLAG_ALLOW_SYSTEM_PEERS;

    DWORD bytes = 0;
    if (!DeviceIoControl(static_cast<HANDLE>(deviceHandle_), IOCTL_DP_SET_POLICY,
                         &pol, sizeof(pol), nullptr, 0, &bytes, nullptr)) {
        return Result::Fail("IOCTL_DP_SET_POLICY failed: " + winErrorText(GetLastError()));
    }
    return Result::Ok();
}

Result KernelDriverClient::registerPid(uint32_t pid, uint64_t creationTime, uint32_t role) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!deviceHandle_ || deviceHandle_ == INVALID_HANDLE_VALUE) {
        return Result::Fail("Kernel driver not connected.");
    }
    DP_KERNEL_PID_REQUEST req{};
    req.abiVersion = DP_DRIVER_ABI_VERSION;
    req.pid = pid;
    req.role = role;
    req.creationTime = creationTime;

    DWORD bytes = 0;
    if (!DeviceIoControl(static_cast<HANDLE>(deviceHandle_), IOCTL_DP_REGISTER_PID,
                         &req, sizeof(req), nullptr, 0, &bytes, nullptr)) {
        return Result::Fail("IOCTL_DP_REGISTER_PID failed: " + winErrorText(GetLastError()));
    }
    return Result::Ok();
}

Result KernelDriverClient::unregisterPid(uint32_t pid) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!deviceHandle_ || deviceHandle_ == INVALID_HANDLE_VALUE) {
        return Result::Fail("Kernel driver not connected.");
    }
    DP_KERNEL_PID_REQUEST req{};
    req.abiVersion = DP_DRIVER_ABI_VERSION;
    req.pid = pid;

    DWORD bytes = 0;
    if (!DeviceIoControl(static_cast<HANDLE>(deviceHandle_), IOCTL_DP_UNREGISTER_PID,
                         &req, sizeof(req), nullptr, 0, &bytes, nullptr)) {
        return Result::Fail("IOCTL_DP_UNREGISTER_PID failed: " + winErrorText(GetLastError()));
    }
    return Result::Ok();
}

Result KernelDriverClient::clearPids() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!deviceHandle_ || deviceHandle_ == INVALID_HANDLE_VALUE) {
        return Result::Fail("Kernel driver not connected.");
    }
    DWORD bytes = 0;
    if (!DeviceIoControl(static_cast<HANDLE>(deviceHandle_), IOCTL_DP_CLEAR_PIDS,
                         nullptr, 0, nullptr, 0, &bytes, nullptr)) {
        return Result::Fail("IOCTL_DP_CLEAR_PIDS failed: " + winErrorText(GetLastError()));
    }
    return Result::Ok();
}

KernelDriverLiveStatus KernelDriverClient::queryStatus() {
    KernelDriverLiveStatus out;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!deviceHandle_ || deviceHandle_ == INVALID_HANDLE_VALUE) {
        out.error = "Not connected";
        return out;
    }

    DP_KERNEL_STATUS raw{};
    DWORD bytes = 0;
    if (!DeviceIoControl(static_cast<HANDLE>(deviceHandle_), IOCTL_DP_GET_STATUS,
                         nullptr, 0, &raw, sizeof(raw), &bytes, nullptr) ||
        bytes < sizeof(raw)) {
        out.error = "IOCTL_DP_GET_STATUS failed: " + winErrorText(GetLastError());
        return out;
    }

    out.connected = true;
    out.abiVersion = raw.abiVersion;
    out.activeCallbacks = raw.activeCallbacks;
    out.mode = raw.mode;
    out.policyFlags = raw.policyFlags;
    out.protectedPidCount = raw.protectedPidCount;
    out.queuedEventCount = raw.queuedEventCount;
    out.blockedHandleCount = raw.blockedHandleCount;
    out.auditedHandleCount = raw.auditedHandleCount;
    out.autoProtectedChildCount = raw.autoProtectedChildCount;
    out.imageLoadAuditCount = raw.imageLoadAuditCount;
    out.droppedEventCount = raw.droppedEventCount;
    return out;
}

Json KernelDriverClient::pollAndPublishEvents() {
    Json arr = Json::array();
    DP_KERNEL_POLL_RESPONSE resp{};
    DWORD bytes = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!deviceHandle_ || deviceHandle_ == INVALID_HANDLE_VALUE) {
            return arr;
        }
        if (!DeviceIoControl(static_cast<HANDLE>(deviceHandle_), IOCTL_DP_POLL_EVENTS,
                             nullptr, 0, &resp, sizeof(resp), &bytes, nullptr) ||
            bytes < sizeof(resp)) {
            return arr;
        }
    }

    for (uint32_t i = 0; i < resp.eventCount && i < DP_MAX_POLL_EVENTS; ++i) {
        const auto& ev = resp.events[i];
        std::string kind = "KernelEvent";
        std::string sev = "info";
        std::ostringstream desc;

        switch (ev.eventType) {
            case DP_KEVT_HANDLE_BLOCKED:
                kind = "KernelHandleBlocked";
                sev = "high";
                desc << "Stripped process handle from PID " << ev.sourcePid
                     << " -> protected PID " << ev.targetPid
                     << " (desired=" << formatHexMask(ev.desiredAccess)
                     << ", granted=" << formatHexMask(ev.grantedAccess) << ")";
                break;
            case DP_KEVT_HANDLE_AUDITED:
                kind = "KernelHandleAudited";
                sev = "medium";
                desc << "Audited process handle from PID " << ev.sourcePid
                     << " -> protected PID " << ev.targetPid
                     << " (desired=" << formatHexMask(ev.desiredAccess) << ")";
                break;
            case DP_KEVT_THREAD_BLOCKED:
                kind = "KernelThreadBlocked";
                sev = "high";
                desc << "Stripped thread handle from PID " << ev.sourcePid
                     << " -> protected PID " << ev.targetPid
                     << " (desired=" << formatHexMask(ev.desiredAccess)
                     << ", granted=" << formatHexMask(ev.grantedAccess) << ")";
                break;
            case DP_KEVT_THREAD_AUDITED:
                kind = "KernelThreadAudited";
                sev = "medium";
                desc << "Audited thread handle from PID " << ev.sourcePid
                     << " -> protected PID " << ev.targetPid
                     << " (desired=" << formatHexMask(ev.desiredAccess) << ")";
                break;
            case DP_KEVT_CHILD_PROTECTED:
                kind = "KernelChildProtected";
                sev = "info";
                desc << "Auto-protected child PID " << ev.targetPid
                     << " (parent=" << ev.sourcePid << ", image=" << ev.imageName << ")";
                break;
            case DP_KEVT_PROCESS_EXITED:
                kind = "KernelProcessExited";
                sev = "info";
                desc << "Removed exited PID " << ev.targetPid << " from kernel table";
                break;
            case DP_KEVT_IMAGE_LOADED:
                kind = "KernelImageLoaded";
                sev = "info";
                desc << "Image loaded in protected PID " << ev.targetPid << ": " << ev.imageName;
                break;
            default:
                desc << "Kernel telemetry event type=" << ev.eventType;
                break;
        }

        Json ej = Json::object();
        ej["event_type"] = kind;
        ej["severity"] = sev;
        ej["source_pid"] = static_cast<int64_t>(ev.sourcePid);
        ej["target_pid"] = static_cast<int64_t>(ev.targetPid);
        ej["desired_access"] = formatHexMask(ev.desiredAccess);
        ej["granted_access"] = formatHexMask(ev.grantedAccess);
        ej["image_name"] = std::string(ev.imageName);
        ej["evidence"] = desc.str();
        arr.push_back(std::move(ej));

        ProtectionEvent pe;
        pe.eventType = kind;
        pe.module = "kernel_driver";
        pe.category = "kernel_protection";
        pe.severity = sev;
        pe.confidence = (sev == "high") ? 95 : 70;
        pe.evidence = desc.str();
        pe.policy = (sev == "high") ? "enforce" : "audit";
        pe.action = (sev == "high") ? "stripped_handle" : "logged";
        pe.webhookEligible = (sev == "high" || sev == "medium");
        ProtectionEventBus::instance().publish(std::move(pe));
    }

    return arr;
}

ModuleAssessmentResult KernelDriverClient::evaluatePolicy(const KernelDriverPolicyConfig& cfg) {
    ModuleAssessmentResult res;
    res.module = "KernelDriver";
    res.enabled = cfg.enabled;
    res.policy = policyActionName(cfg.policy);

    if (!cfg.enabled) {
        res.passed = true;
        res.blocked = false;
        res.summary = "Optional kernel protection driver disabled (user-mode protections active).";
        return res;
    }

    std::string effectivePath = runtimeDriverPathOverride();
    if (effectivePath.empty()) {
        effectivePath = cfg.driverPath;
    }
    auto env = queryHostEnvironment(effectivePath);
    if (!isConnected()) {
        auto conn = connect();
        if (!conn && cfg.autoInstallService && env.isElevated && env.driverBinaryExists) {
            (void)installAndStartService(effectivePath);
        }
    }

    if (isConnected()) {
        (void)applyPolicy(cfg);
        FILETIME ct{}, et{}, kt{}, ut{};
        uint64_t creationTime = 0;
        if (GetProcessTimes(GetCurrentProcess(), &ct, &et, &kt, &ut)) {
            creationTime = (static_cast<uint64_t>(ct.dwHighDateTime) << 32) | ct.dwLowDateTime;
        }
        (void)registerPid(GetCurrentProcessId(), creationTime, DP_KROLE_PARENT);
        auto st = queryStatus();
        (void)pollAndPublishEvents();

        res.passed = true;
        res.blocked = false;
        res.confidenceScore = 100;
        std::ostringstream oss;
        oss << "DualPackProtector.sys active (ObCallbacks="
            << ((st.activeCallbacks & DP_KCB_OB_CALLBACKS) ? "on" : "off")
            << ", ProcessNotify=" << ((st.activeCallbacks & DP_KCB_PROCESS_NOTIFY) ? "on" : "off")
            << ", ImageNotify=" << ((st.activeCallbacks & DP_KCB_IMAGE_NOTIFY) ? "on" : "off")
            << ", protectedPIDs=" << st.protectedPidCount
            << ", blockedHandles=" << st.blockedHandleCount << ").";
        res.summary = oss.str();

        AssessmentFinding f;
        f.id = "kdrv_active";
        f.module = "KernelDriver";
        f.name = "DualPackProtector.sys connected";
        f.triggered = false;
        f.confidence = 100;
        f.severity = "info";
        f.explanation = res.summary;
        f.evidence = env.resolvedDriverPath;
        res.findings.push_back(std::move(f));
        return res;
    }

    // Driver is enabled in policy, but not currently loaded/reachable.
    AssessmentFinding f;
    f.id = "kdrv_unavailable";
    f.module = "KernelDriver";
    f.name = "Optional kernel driver unavailable";
    f.triggered = true;
    f.confidence = 90;
    f.severity = cfg.requireDriverActive ? "definitive" : "suspicious";
    std::ostringstream oss;
    oss << "DualPackProtector.sys is not running (service=" << env.serviceState
        << ", elevated=" << (env.isElevated ? "yes" : "no")
        << ", binary=" << (env.driverBinaryExists ? "present" : "missing")
        << ", signed=" << (env.driverBinarySigned ? "yes" : "no") << ").";
    f.explanation = oss.str();
    f.evidence = env.signatureDetail;
    res.findings.push_back(std::move(f));

    if (cfg.requireDriverActive && (cfg.policy == PolicyAction::Enforce || cfg.policy == PolicyAction::Terminate)) {
        res.passed = false;
        res.blocked = true;
        res.confidenceScore = 90;
        res.summary = "Required kernel driver DualPackProtector.sys is not active; launch blocked by policy.";
    } else {
        res.passed = true;
        res.blocked = false;
        res.confidenceScore = 0;
        res.summary = "DualPackProtector.sys not loaded; gracefully falling back to user-mode ProcessProtection.";
    }
    return res;
}

} // namespace dp
