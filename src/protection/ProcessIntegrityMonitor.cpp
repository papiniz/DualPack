#include "protection/ProcessIntegrityMonitor.hpp"
#include "core/Paths.hpp"
#include "pe/PeAnalyzer.hpp"
#include "protection/EventBus.hpp"

#include <Windows.h>
#include <algorithm>

namespace dp {

namespace {

void emitChildEvent(const std::string& type, const std::string& sev, uint32_t conf,
                    const std::string& evidence, const std::string& policy, const std::string& action) {
    ProtectionEvent ev;
    ev.eventType = type;
    ev.module = "child_process_protection";
    ev.category = "child_process";
    ev.severity = sev;
    ev.confidence = conf;
    ev.evidence = evidence;
    ev.policy = policy;
    ev.action = action;
    ProtectionEventBus::instance().publish(std::move(ev));
}

} // namespace

Json ChildProcessRecord::toJson() const {
    Json j = Json::object();
    j["slotIndex"] = static_cast<int64_t>(slotIndex);
    j["label"] = label;
    j["identity"] = identity.toJson();
    j["policyId"] = policyId;
    j["protectionStatus"] = protectionStatus;
    j["integrityStatus"] = integrityStatus;
    j["runtimeStatus"] = runtimeStatus;
    j["lastVerification"] = lastVerification;
    j["exitCode"] = static_cast<int64_t>(exitCode);
    j["unexpectedTermination"] = unexpectedTermination;
    return j;
}

ChildProcessProtectionManager& ChildProcessProtectionManager::globalInstance() {
    static ChildProcessProtectionManager mgr;
    return mgr;
}

void ChildProcessProtectionManager::reset(const ChildProcessProtectionConfig& cfg, const std::string& policyId) {
    std::lock_guard<std::mutex> lk(mu_);
    cfg_ = cfg;
    policyId_ = policyId;
    records_.clear();
}

ChildProcessRecord ChildProcessProtectionManager::registerChild(
    size_t slotIndex,
    const std::string& label,
    void* processHandle,
    uint32_t pid,
    const std::filesystem::path& expectedExePath) {
    ChildProcessRecord rec;
    rec.slotIndex = slotIndex;
    rec.label = label;
    rec.policyId = policyId_;
    rec.lastVerification = currentUtcTimestampIso();

    if (!processHandle || pid == 0) {
        rec.protectionStatus = "failed";
        rec.integrityStatus = "Unavailable";
        rec.runtimeStatus = "launch_failed";
        emitChildEvent("ChildProcessPolicyViolation", "critical", 100,
                       "Invalid handle/PID for child '" + label + "'", policyId_, "blocked");
        std::lock_guard<std::mutex> lk(mu_);
        records_.push_back(rec);
        return rec;
    }

    rec.identity = ProcessProtection::captureIdentity(processHandle, cfg_.executableIntegrity);
    if (rec.identity.pid == 0) rec.identity.pid = pid;
    if (rec.identity.parentPid == 0) rec.identity.parentPid = GetCurrentProcessId();
    rec.runtimeStatus = "running";

    emitChildEvent("ChildProcessCreated", "info", 100,
                   "slot=" + std::to_string(slotIndex) + ", pid=" + std::to_string(rec.identity.pid) +
                   ", created=" + rec.identity.creationTimestampIso, policyId_, "allowed");

    bool integrityOk = true;
    if (cfg_.enabled && cfg_.executableIntegrity) {
        std::filesystem::path target = !expectedExePath.empty()
            ? expectedExePath
            : std::filesystem::path(utf8ToWide(rec.identity.executablePath));
        if (!target.empty() && std::filesystem::exists(target)) {
            auto pe = PeAnalyzer::analyzeFile(target);
            integrityOk = pe.isValidPe && pe.sectionTableConsistent;
        }
    }

    rec.integrityStatus = integrityOk ? "Valid" : "Modified";
    rec.protectionStatus = cfg_.enabled ? (integrityOk ? "protected" : "policy_violation") : "disabled";

    emitChildEvent("ChildProcessRegistered", "info", 100,
                   "label=" + label + ", pid=" + std::to_string(rec.identity.pid) + ", status=" + rec.protectionStatus,
                   policyId_, "allowed");

    if (cfg_.enabled) {
        if (integrityOk) {
            emitChildEvent("ChildProcessIntegrityVerified", "info", 100,
                           "pid=" + std::to_string(rec.identity.pid) + ", sha256=" + rec.identity.imageSha256.substr(0, 16),
                           policyId_, "allowed");
        } else {
            emitChildEvent("ChildProcessIntegrityMismatch", "critical", 95,
                           "pid=" + std::to_string(rec.identity.pid) + ", path=" + rec.identity.executablePath,
                           policyId_, "warned");
        }
    }

    std::lock_guard<std::mutex> lk(mu_);
    bool replaced = false;
    for (auto& existing : records_) {
        if (existing.slotIndex == slotIndex) {
            existing = rec;
            replaced = true;
            break;
        }
    }
    if (!replaced) records_.push_back(rec);
    return rec;
}

bool ChildProcessProtectionManager::verifyChildIdentity(size_t slotIndex, void* processHandle) {
    ChildProcessRecord expected;
    bool found = false;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& r : records_) {
            if (r.slotIndex == slotIndex) {
                expected = r;
                found = true;
                break;
            }
        }
    }
    if (!found || !processHandle) return false;

    auto live = ProcessProtection::captureIdentity(processHandle, false);
    bool ok = ProcessProtection::verifyIdentityMatch(expected.identity, live);
    std::string now = currentUtcTimestampIso();

    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& r : records_) {
            if (r.slotIndex == slotIndex) {
                r.lastVerification = now;
                if (!ok) {
                    r.integrityStatus = "IdentityMismatch";
                    r.protectionStatus = "policy_violation";
                }
                break;
            }
        }
    }

    if (!ok) {
        emitChildEvent("ChildProcessIntegrityMismatch", "critical", 95,
                       "PID reuse or identity mismatch on slot=" + std::to_string(slotIndex),
                       policyId_, "warned");
    }
    return ok;
}

void ChildProcessProtectionManager::recordChildExit(size_t slotIndex, uint32_t exitCode, bool expectedCleanExit) {
    bool abnormal = false;
    uint32_t pid = 0;
    std::string label;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& r : records_) {
            if (r.slotIndex == slotIndex) {
                r.exitCode = exitCode;
                r.lastVerification = currentUtcTimestampIso();
                // Windows crash/abnormal NTSTATUS exit codes (e.g. 0xC0000005, 0xC0000409, or non-zero when unexpected)
                abnormal = cfg_.unexpectedTerminationDetection &&
                           ((exitCode >= 0xC0000000UL) || (!expectedCleanExit && exitCode != 0));
                r.unexpectedTermination = abnormal;
                r.runtimeStatus = abnormal ? "terminated_unexpectedly" : "exited";
                r.identity.lifecycleState = r.runtimeStatus;
                pid = r.identity.pid;
                label = r.label;
                break;
            }
        }
    }

    if (abnormal) {
        emitChildEvent("ChildProcessUnexpectedTermination", "critical", 90,
                       "label=" + label + ", pid=" + std::to_string(pid) + ", exitCode=" + std::to_string(exitCode),
                       policyId_, "logged");
    } else {
        emitChildEvent("ChildProcessExited", "info", 100,
                       "label=" + label + ", pid=" + std::to_string(pid) + ", exitCode=" + std::to_string(exitCode),
                       policyId_, "completed");
    }
}

void ChildProcessProtectionManager::recordLaunchFailure(size_t slotIndex, const std::string& label, const std::string& reason) {
    ChildProcessRecord rec;
    rec.slotIndex = slotIndex;
    rec.label = label;
    rec.policyId = policyId_;
    rec.protectionStatus = "failed";
    rec.integrityStatus = "Unavailable";
    rec.runtimeStatus = "launch_failed";
    rec.lastVerification = currentUtcTimestampIso();
    {
        std::lock_guard<std::mutex> lk(mu_);
        records_.push_back(rec);
    }
    emitChildEvent("ChildProcessPolicyViolation", "critical", 100,
                   "Launch failed for '" + label + "': " + reason, policyId_, "blocked");
}

std::vector<ChildProcessRecord> ChildProcessProtectionManager::snapshotRecords() const {
    std::lock_guard<std::mutex> lk(mu_);
    return records_;
}

} // namespace dp
