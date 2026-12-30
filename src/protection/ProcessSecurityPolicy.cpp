#include "protection/ProcessSecurityPolicy.hpp"

#include <set>

namespace dp {

namespace {

bool checkKeys(const Json& j, const std::set<std::string>& allowed, const std::string& ctx, std::string& err) {
    if (!j.isObject()) { err = ctx + " must be an object"; return false; }
    for (const auto& [k, _] : j.asObject()) {
        if (!allowed.count(k)) { err = "Unknown key '" + k + "' in " + ctx; return false; }
    }
    return true;
}

bool readBool(const Json& j, const std::string& k, bool& out, const std::string& ctx, std::string& err) {
    if (!j.contains(k)) return true;
    if (!j[k].isBool()) { err = ctx + "." + k + " must be boolean"; return false; }
    out = j[k].asBool();
    return true;
}

bool readStr(const Json& j, const std::string& k, std::string& out, const std::string& ctx, std::string& err) {
    if (!j.contains(k)) return true;
    if (!j[k].isString()) { err = ctx + "." + k + " must be string"; return false; }
    out = j[k].asString();
    return true;
}

} // namespace

Json ProcessProtectionConfig::toJson() const {
    Json j = Json::object();
    j["enabled"] = enabled;
    j["mode"] = mode;
    j["identity_validation"] = identityValidation;
    j["handle_security_audit"] = handleSecurityAudit;
    j["memory_integrity"] = memoryIntegrity;
    j["module_integrity"] = moduleIntegrity;
    j["executable_integrity"] = executableIntegrity;
    j["apply_restricted_dacl"] = applyRestrictedDacl;
    j["child_process_policy"] = childProcessPolicy;
    j["event_reporting"] = eventReporting;
    return j;
}

Expected<ProcessProtectionConfig> ProcessProtectionConfig::fromJsonStrict(const Json& j) {
    std::string err;
    static const std::set<std::string> kKeys = {
        "enabled", "mode", "identity_validation", "handle_security_audit",
        "memory_integrity", "module_integrity", "executable_integrity",
        "apply_restricted_dacl", "child_process_policy", "event_reporting"
    };
    if (!checkKeys(j, kKeys, "process_protection", err)) return Expected<ProcessProtectionConfig>::Fail(err);

    ProcessProtectionConfig c;
    if (!readBool(j, "enabled", c.enabled, "process_protection", err) ||
        !readStr(j, "mode", c.mode, "process_protection", err) ||
        !readBool(j, "identity_validation", c.identityValidation, "process_protection", err) ||
        !readBool(j, "handle_security_audit", c.handleSecurityAudit, "process_protection", err) ||
        !readBool(j, "memory_integrity", c.memoryIntegrity, "process_protection", err) ||
        !readBool(j, "module_integrity", c.moduleIntegrity, "process_protection", err) ||
        !readBool(j, "executable_integrity", c.executableIntegrity, "process_protection", err) ||
        !readBool(j, "apply_restricted_dacl", c.applyRestrictedDacl, "process_protection", err) ||
        !readStr(j, "child_process_policy", c.childProcessPolicy, "process_protection", err) ||
        !readBool(j, "event_reporting", c.eventReporting, "process_protection", err)) {
        return Expected<ProcessProtectionConfig>::Fail(err);
    }
    static const std::set<std::string> kModes = {"disabled", "audit", "warn", "enforce"};
    static const std::set<std::string> kChildPols = {"inherit", "audit", "disabled"};
    if (!kModes.count(c.mode)) return Expected<ProcessProtectionConfig>::Fail("Invalid process_protection.mode: " + c.mode);
    if (!kChildPols.count(c.childProcessPolicy)) return Expected<ProcessProtectionConfig>::Fail("Invalid process_protection.child_process_policy: " + c.childProcessPolicy);
    return Expected<ProcessProtectionConfig>::Ok(std::move(c));
}

Json ChildProcessProtectionConfig::toJson() const {
    Json j = Json::object();
    j["enabled"] = enabled;
    j["inherit_parent_policy"] = inheritParentPolicy;
    j["identity_validation"] = identityValidation;
    j["executable_integrity"] = executableIntegrity;
    j["memory_integrity"] = memoryIntegrity;
    j["module_integrity"] = moduleIntegrity;
    j["lifecycle_monitoring"] = lifecycleMonitoring;
    j["unexpected_termination_detection"] = unexpectedTerminationDetection;
    return j;
}

Expected<ChildProcessProtectionConfig> ChildProcessProtectionConfig::fromJsonStrict(const Json& j) {
    std::string err;
    static const std::set<std::string> kKeys = {
        "enabled", "inherit_parent_policy", "identity_validation",
        "executable_integrity", "memory_integrity", "module_integrity",
        "lifecycle_monitoring", "unexpected_termination_detection"
    };
    if (!checkKeys(j, kKeys, "child_process_protection", err)) return Expected<ChildProcessProtectionConfig>::Fail(err);

    ChildProcessProtectionConfig c;
    if (!readBool(j, "enabled", c.enabled, "child_process_protection", err) ||
        !readBool(j, "inherit_parent_policy", c.inheritParentPolicy, "child_process_protection", err) ||
        !readBool(j, "identity_validation", c.identityValidation, "child_process_protection", err) ||
        !readBool(j, "executable_integrity", c.executableIntegrity, "child_process_protection", err) ||
        !readBool(j, "memory_integrity", c.memoryIntegrity, "child_process_protection", err) ||
        !readBool(j, "module_integrity", c.moduleIntegrity, "child_process_protection", err) ||
        !readBool(j, "lifecycle_monitoring", c.lifecycleMonitoring, "child_process_protection", err) ||
        !readBool(j, "unexpected_termination_detection", c.unexpectedTerminationDetection, "child_process_protection", err)) {
        return Expected<ChildProcessProtectionConfig>::Fail(err);
    }
    return Expected<ChildProcessProtectionConfig>::Ok(std::move(c));
}

} // namespace dp
