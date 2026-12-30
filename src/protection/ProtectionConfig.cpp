#include "protection/ProtectionTypes.hpp"

#include <Windows.h>
#include <cstdio>
#include <set>

namespace dp {

namespace {

bool checkAllowedKeys(const Json& obj, const std::set<std::string>& allowed, const std::string& ctx, std::string& err) {
    if (!obj.isObject()) {
        err = ctx + " must be a JSON object";
        return false;
    }
    for (const auto& [k, _] : obj.asObject()) {
        if (allowed.find(k) == allowed.end()) {
            err = "Unknown configuration key '" + k + "' in " + ctx;
            return false;
        }
    }
    return true;
}

bool readOptBool(const Json& obj, const std::string& key, bool& out, const std::string& ctx, std::string& err) {
    if (!obj.contains(key)) return true;
    const auto& v = obj[key];
    if (!v.isBool()) {
        err = ctx + "." + key + " must be a boolean";
        return false;
    }
    out = v.asBool();
    return true;
}

bool readOptString(const Json& obj, const std::string& key, std::string& out, const std::string& ctx, std::string& err) {
    if (!obj.contains(key)) return true;
    const auto& v = obj[key];
    if (!v.isString()) {
        err = ctx + "." + key + " must be a string";
        return false;
    }
    out = v.asString();
    return true;
}

bool readOptU32(const Json& obj, const std::string& key, uint32_t& out, uint32_t minV, uint32_t maxV, const std::string& ctx, std::string& err) {
    if (!obj.contains(key)) return true;
    const auto& v = obj[key];
    if (!v.isNumber()) {
        err = ctx + "." + key + " must be a number";
        return false;
    }
    int64_t n = v.asInt();
    if (n < static_cast<int64_t>(minV) || n > static_cast<int64_t>(maxV)) {
        err = ctx + "." + key + " out of range (" + std::to_string(minV) + ".." + std::to_string(maxV) + ")";
        return false;
    }
    out = static_cast<uint32_t>(n);
    return true;
}

bool readOptStringList(const Json& obj, const std::string& key, std::vector<std::string>& out, const std::string& ctx, std::string& err) {
    if (!obj.contains(key)) return true;
    const auto& v = obj[key];
    if (!v.isArray()) {
        err = ctx + "." + key + " must be an array of strings";
        return false;
    }
    out.clear();
    for (const auto& item : v.asArray()) {
        if (!item.isString()) {
            err = ctx + "." + key + " contains non-string element";
            return false;
        }
        if (!item.asString().empty()) out.push_back(item.asString());
    }
    return true;
}

bool readOptPolicy(const Json& obj, const std::string& key, PolicyAction& out, const std::string& ctx, std::string& err) {
    if (!obj.contains(key)) return true;
    const auto& v = obj[key];
    if (!v.isString()) {
        err = ctx + "." + key + " must be a policy string (audit|warn|enforce|terminate)";
        return false;
    }
    auto parsed = policyActionFromName(v.asString());
    if (!parsed) {
        err = ctx + "." + key + ": " + parsed.error;
        return false;
    }
    out = parsed.value;
    return true;
}

bool readPlatformSpec(const Json& obj, const std::string& key, PlatformRequirementSpec& out, std::string& err) {
    if (!obj.contains(key)) return true;
    const auto& sub = obj[key];
    if (!checkAllowedKeys(sub, {"enabled", "required"}, "platform_requirements." + key, err)) return false;
    if (!readOptBool(sub, "enabled", out.enabled, "platform_requirements." + key, err)) return false;
    if (!readOptBool(sub, "required", out.required, "platform_requirements." + key, err)) return false;
    if (out.required && !out.enabled) {
        err = "platform_requirements." + key + " cannot be required while disabled";
        return false;
    }
    return true;
}

Json platformSpecToJson(const PlatformRequirementSpec& s) {
    Json j = Json::object();
    j["enabled"] = s.enabled;
    j["required"] = s.required;
    return j;
}

Json stringVecToJson(const std::vector<std::string>& v) {
    Json arr = Json::array();
    for (const auto& s : v) arr.push_back(s);
    return arr;
}

} // namespace

const char* policyActionName(PolicyAction a) {
    switch (a) {
        case PolicyAction::Audit: return "audit";
        case PolicyAction::Warn: return "warn";
        case PolicyAction::Enforce: return "enforce";
        case PolicyAction::Terminate: return "terminate";
    }
    return "audit";
}

Expected<PolicyAction> policyActionFromName(const std::string& s) {
    if (s == "audit" || s == "configurable") return Expected<PolicyAction>::Ok(PolicyAction::Audit);
    if (s == "warn") return Expected<PolicyAction>::Ok(PolicyAction::Warn);
    if (s == "enforce") return Expected<PolicyAction>::Ok(PolicyAction::Enforce);
    if (s == "terminate") return Expected<PolicyAction>::Ok(PolicyAction::Terminate);
    return Expected<PolicyAction>::Fail("Invalid policy action '" + s + "' (expected audit, warn, enforce, or terminate)");
}

const char* integrityStateName(IntegrityState st) {
    switch (st) {
        case IntegrityState::Valid: return "Valid";
        case IntegrityState::Modified: return "Modified";
        case IntegrityState::Missing: return "Missing";
        case IntegrityState::Unexpected: return "Unexpected";
        case IntegrityState::Unavailable: return "Unavailable";
        case IntegrityState::VerificationFailed: return "VerificationFailed";
        case IntegrityState::NotApplicable: return "NotApplicable";
    }
    return "VerificationFailed";
}

std::string currentUtcTimestampIso() {
    SYSTEMTIME st{};
    GetSystemTime(&st);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02uZ",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

Json ProtectionConfig::toJson(bool stripWebhookSecrets) const {
    Json j = Json::object();
    j["schema_version"] = static_cast<int64_t>(schemaVersion);
    j["preset_name"] = presetName;

    Json sb = Json::object();
    sb["enabled"] = antiSandbox.enabled;
    sb["policy"] = policyActionName(antiSandbox.policy);
    sb["min_confidence_to_block"] = static_cast<int64_t>(antiSandbox.minConfidenceToBlock);
    sb["check_hardware_consistency"] = antiSandbox.checkHardwareConsistency;
    sb["check_system_config"] = antiSandbox.checkSystemConfig;
    sb["check_hypervisor_artifacts"] = antiSandbox.checkHypervisorArtifacts;
    j["anti_sandbox"] = std::move(sb);

    Json dbg = Json::object();
    dbg["enabled"] = antiDebugger.enabled;
    dbg["policy"] = policyActionName(antiDebugger.policy);
    dbg["allow_in_dev_env"] = antiDebugger.allowInDevEnv;
    dbg["check_user_mode_api"] = antiDebugger.checkUserModeApi;
    dbg["check_remote_debugger"] = antiDebugger.checkRemoteDebugger;
    dbg["check_hardware_breakpoints"] = antiDebugger.checkHardwareBreakpoints;
    j["anti_debugger"] = std::move(dbg);

    Json dmp = Json::object();
    dmp["enabled"] = antiDumper.enabled;
    dmp["policy"] = policyActionName(antiDumper.policy);
    dmp["check_executable_sections"] = antiDumper.checkExecutableSections;
    dmp["check_loaded_modules"] = antiDumper.checkLoadedModules;
    dmp["check_image_headers"] = antiDumper.checkImageHeaders;
    j["anti_dumper"] = std::move(dmp);

    Json vml = Json::object();
    vml["enabled"] = vmHardenedLoader.enabled;
    vml["policy"] = policyActionName(vmHardenedLoader.policy);
    vml["min_independent_evidence"] = static_cast<int64_t>(vmHardenedLoader.minIndependentEvidence);
    vml["scan_loaded_drivers"] = vmHardenedLoader.scanLoadedDrivers;
    vml["scan_services_registry"] = vmHardenedLoader.scanServicesRegistry;
    vml["signature_db_path"] = vmHardenedLoader.signatureDbPath;
    j["vmhardenedloader"] = std::move(vml);

    Json pr = Json::object();
    pr["hvci"] = platformSpecToJson(platformRequirements.hvci);
    pr["tpm20"] = platformSpecToJson(platformRequirements.tpm20);
    pr["ftpm"] = platformSpecToJson(platformRequirements.ftpm);
    pr["secure_boot"] = platformSpecToJson(platformRequirements.secureBoot);
    pr["iommu"] = platformSpecToJson(platformRequirements.iommu);
    pr["vbs"] = platformSpecToJson(platformRequirements.vbs);
    pr["memory_integrity"] = platformSpecToJson(platformRequirements.memoryIntegrity);
    j["platform_requirements"] = std::move(pr);

    Json ig = Json::object();
    ig["enabled"] = integrity.enabled;
    ig["policy"] = policyActionName(integrity.policy);
    ig["crc32"] = integrity.crc32;
    ig["crc64"] = integrity.crc64;
    ig["sha256"] = integrity.sha256;
    ig["sha384"] = integrity.sha384;
    ig["sha512"] = integrity.sha512;
    ig["cryptographic_verification"] = integrity.cryptographicVerification;
    ig["verify_sections"] = integrity.verifySections;
    ig["verify_modules"] = integrity.verifyModules;
    ig["verify_config"] = integrity.verifyConfig;
    ig["runtime_monitoring"] = integrity.runtimeMonitoring;
    ig["verify_interval_ms"] = static_cast<int64_t>(integrity.verifyIntervalMs);
    j["integrity"] = std::move(ig);

    Json bl = Json::object();
    bl["enabled"] = blacklist.enabled;
    bl["policy"] = policyActionName(blacklist.policy);
    bl["match_mode"] = blacklist.matchMode;
    bl["case_sensitive"] = blacklist.caseSensitive;
    bl["blocked_usernames"] = stringVecToJson(blacklist.blockedUsernames);
    bl["blocked_computer_names"] = stringVecToJson(blacklist.blockedComputerNames);
    bl["blocked_file_paths"] = stringVecToJson(blacklist.blockedFilePaths);
    bl["blocked_process_names"] = stringVecToJson(blacklist.blockedProcessNames);
    bl["blocked_registry_keys"] = stringVecToJson(blacklist.blockedRegistryKeys);
    bl["blocked_env_vars"] = stringVecToJson(blacklist.blockedEnvVars);
    j["blacklist"] = std::move(bl);

    Json wc = Json::object();
    wc["enabled"] = windowsCompatibility.enabled;
    wc["policy"] = policyActionName(windowsCompatibility.policy);
    wc["min_version_preset"] = windowsCompatibility.minVersionPreset;
    wc["custom_min_build"] = static_cast<int64_t>(windowsCompatibility.customMinBuild);
    wc["required_arch"] = windowsCompatibility.requiredArch;
    wc["detect_version_spoofing"] = windowsCompatibility.detectVersionSpoofing;
    j["windows_compatibility"] = std::move(wc);

    Json net = Json::object();
    net["enabled"] = internetRequirement.enabled;
    net["policy"] = policyActionName(internetRequirement.policy);
    net["probe_url"] = internetRequirement.probeUrl;
    net["timeout_ms"] = static_cast<int64_t>(internetRequirement.timeoutMs);
    j["internet_requirement"] = std::move(net);

    Json ic = Json::object();
    ic["scope"] = instanceControl.scope;
    ic["max_instances"] = static_cast<int64_t>(instanceControl.maxInstances);
    ic["instance_identity"] = instanceControl.instanceIdentity;
    ic["duplicate_action"] = instanceControl.duplicateAction;
    ic["custom_message"] = instanceControl.customMessage;
    ic["enable_stale_recovery"] = instanceControl.enableStaleRecovery;
    j["instance_control"] = std::move(ic);

    Json wh = Json::object();
    wh["enabled"] = webhooks.enabled;
    wh["summary_interval_ms"] = static_cast<int64_t>(webhooks.summaryIntervalMs);
    Json eps = Json::array();
    for (const auto& ep : webhooks.endpoints) {
        Json ej = Json::object();
        ej["id"] = ep.id;
        ej["display_name"] = ep.displayName;
        ej["provider"] = ep.provider;
        ej["enabled"] = ep.enabled;
        if (!stripWebhookSecrets) {
            if (!ep.encryptedUrlB64.empty()) ej["encrypted_url_b64"] = ep.encryptedUrlB64;
            if (!ep.transientUrl.empty()) ej["sealed_url"] = ep.transientUrl;
        }
        ej["template_kind"] = ep.templateKind;
        ej["custom_template"] = ep.customTemplate;
        ej["delivery_modes"] = stringVecToJson(ep.deliveryModes);
        ej["event_filters"] = stringVecToJson(ep.eventFilters);
        ej["max_retries"] = static_cast<int64_t>(ep.maxRetries);
        ej["timeout_ms"] = static_cast<int64_t>(ep.timeoutMs);
        ej["cooldown_ms"] = static_cast<int64_t>(ep.cooldownMs);
        ej["rate_limit_per_min"] = static_cast<int64_t>(ep.rateLimitPerMin);
        ej["block_private_networks"] = ep.blockPrivateNetworks;
        eps.push_back(std::move(ej));
    }
    wh["endpoints"] = std::move(eps);
    j["webhooks"] = std::move(wh);
    j["process_protection"] = processProtection.toJson();
    j["child_process_protection"] = childProcessProtection.toJson();

    Json kd = Json::object();
    kd["enabled"] = kernelDriver.enabled;
    kd["policy"] = policyActionName(kernelDriver.policy);
    kd["driver_path"] = kernelDriver.driverPath;
    kd["auto_install_service"] = kernelDriver.autoInstallService;
    kd["strip_process_handles"] = kernelDriver.stripProcessHandles;
    kd["strip_thread_handles"] = kernelDriver.stripThreadHandles;
    kd["protect_child_processes"] = kernelDriver.protectChildProcesses;
    kd["audit_image_loads"] = kernelDriver.auditImageLoads;
    kd["allow_system_peers"] = kernelDriver.allowSystemPeers;
    kd["require_driver_active"] = kernelDriver.requireDriverActive;
    j["kernel_driver"] = std::move(kd);

    return j;
}

Expected<ProtectionConfig> ProtectionConfig::fromJsonStrict(const Json& j) {
    std::string err;
    static const std::set<std::string> kRootKeys = {
        "schema_version", "preset_name", "anti_sandbox", "anti_debugger", "anti_dumper",
        "vmhardenedloader", "platform_requirements", "integrity", "blacklist",
        "windows_compatibility", "internet_requirement", "instance_control", "webhooks",
        "process_protection", "child_process_protection", "kernel_driver"
    };
    if (!checkAllowedKeys(j, kRootKeys, "protection_config", err)) {
        return Expected<ProtectionConfig>::Fail(err);
    }

    ProtectionConfig cfg;
    if (!readOptU32(j, "schema_version", cfg.schemaVersion, 1, 1, "protection_config", err) ||
        !readOptString(j, "preset_name", cfg.presetName, "protection_config", err)) {
        return Expected<ProtectionConfig>::Fail(err);
    }

    if (j.contains("anti_sandbox")) {
        const auto& sb = j["anti_sandbox"];
        if (!checkAllowedKeys(sb, {"enabled", "policy", "min_confidence_to_block",
                                   "check_hardware_consistency", "check_system_config",
                                   "check_hypervisor_artifacts"}, "anti_sandbox", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (!readOptBool(sb, "enabled", cfg.antiSandbox.enabled, "anti_sandbox", err) ||
            !readOptPolicy(sb, "policy", cfg.antiSandbox.policy, "anti_sandbox", err) ||
            !readOptU32(sb, "min_confidence_to_block", cfg.antiSandbox.minConfidenceToBlock, 1, 100, "anti_sandbox", err) ||
            !readOptBool(sb, "check_hardware_consistency", cfg.antiSandbox.checkHardwareConsistency, "anti_sandbox", err) ||
            !readOptBool(sb, "check_system_config", cfg.antiSandbox.checkSystemConfig, "anti_sandbox", err) ||
            !readOptBool(sb, "check_hypervisor_artifacts", cfg.antiSandbox.checkHypervisorArtifacts, "anti_sandbox", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
    }

    if (j.contains("anti_debugger")) {
        const auto& dbg = j["anti_debugger"];
        if (!checkAllowedKeys(dbg, {"enabled", "policy", "allow_in_dev_env",
                                    "check_user_mode_api", "check_remote_debugger",
                                    "check_hardware_breakpoints"}, "anti_debugger", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (!readOptBool(dbg, "enabled", cfg.antiDebugger.enabled, "anti_debugger", err) ||
            !readOptPolicy(dbg, "policy", cfg.antiDebugger.policy, "anti_debugger", err) ||
            !readOptBool(dbg, "allow_in_dev_env", cfg.antiDebugger.allowInDevEnv, "anti_debugger", err) ||
            !readOptBool(dbg, "check_user_mode_api", cfg.antiDebugger.checkUserModeApi, "anti_debugger", err) ||
            !readOptBool(dbg, "check_remote_debugger", cfg.antiDebugger.checkRemoteDebugger, "anti_debugger", err) ||
            !readOptBool(dbg, "check_hardware_breakpoints", cfg.antiDebugger.checkHardwareBreakpoints, "anti_debugger", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
    }

    if (j.contains("anti_dumper")) {
        const auto& dmp = j["anti_dumper"];
        if (!checkAllowedKeys(dmp, {"enabled", "policy", "check_executable_sections",
                                    "check_loaded_modules", "check_image_headers"}, "anti_dumper", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (!readOptBool(dmp, "enabled", cfg.antiDumper.enabled, "anti_dumper", err) ||
            !readOptPolicy(dmp, "policy", cfg.antiDumper.policy, "anti_dumper", err) ||
            !readOptBool(dmp, "check_executable_sections", cfg.antiDumper.checkExecutableSections, "anti_dumper", err) ||
            !readOptBool(dmp, "check_loaded_modules", cfg.antiDumper.checkLoadedModules, "anti_dumper", err) ||
            !readOptBool(dmp, "check_image_headers", cfg.antiDumper.checkImageHeaders, "anti_dumper", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
    }

    if (j.contains("vmhardenedloader")) {
        const auto& vml = j["vmhardenedloader"];
        if (!checkAllowedKeys(vml, {"enabled", "policy", "min_independent_evidence",
                                    "scan_loaded_drivers", "scan_services_registry",
                                    "signature_db_path"}, "vmhardenedloader", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (!readOptBool(vml, "enabled", cfg.vmHardenedLoader.enabled, "vmhardenedloader", err) ||
            !readOptPolicy(vml, "policy", cfg.vmHardenedLoader.policy, "vmhardenedloader", err) ||
            !readOptU32(vml, "min_independent_evidence", cfg.vmHardenedLoader.minIndependentEvidence, 1, 10, "vmhardenedloader", err) ||
            !readOptBool(vml, "scan_loaded_drivers", cfg.vmHardenedLoader.scanLoadedDrivers, "vmhardenedloader", err) ||
            !readOptBool(vml, "scan_services_registry", cfg.vmHardenedLoader.scanServicesRegistry, "vmhardenedloader", err) ||
            !readOptString(vml, "signature_db_path", cfg.vmHardenedLoader.signatureDbPath, "vmhardenedloader", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
    }

    if (j.contains("platform_requirements")) {
        const auto& pr = j["platform_requirements"];
        if (!checkAllowedKeys(pr, {"hvci", "tpm", "tpm20", "ftpm", "secure_boot",
                                   "iommu", "vbs", "memory_integrity"}, "platform_requirements", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (!readPlatformSpec(pr, "hvci", cfg.platformRequirements.hvci, err) ||
            !readPlatformSpec(pr, "tpm", cfg.platformRequirements.tpm20, err) ||
            !readPlatformSpec(pr, "tpm20", cfg.platformRequirements.tpm20, err) ||
            !readPlatformSpec(pr, "ftpm", cfg.platformRequirements.ftpm, err) ||
            !readPlatformSpec(pr, "secure_boot", cfg.platformRequirements.secureBoot, err) ||
            !readPlatformSpec(pr, "iommu", cfg.platformRequirements.iommu, err) ||
            !readPlatformSpec(pr, "vbs", cfg.platformRequirements.vbs, err) ||
            !readPlatformSpec(pr, "memory_integrity", cfg.platformRequirements.memoryIntegrity, err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
    }

    if (j.contains("integrity")) {
        const auto& ig = j["integrity"];
        if (!checkAllowedKeys(ig, {"enabled", "policy", "crc32", "crc64", "sha256", "sha384", "sha512",
                                   "cryptographic_verification", "verify_sections", "verify_modules",
                                   "verify_config", "runtime_monitoring", "verify_interval_ms"}, "integrity", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (!readOptBool(ig, "enabled", cfg.integrity.enabled, "integrity", err) ||
            !readOptPolicy(ig, "policy", cfg.integrity.policy, "integrity", err) ||
            !readOptBool(ig, "crc32", cfg.integrity.crc32, "integrity", err) ||
            !readOptBool(ig, "crc64", cfg.integrity.crc64, "integrity", err) ||
            !readOptBool(ig, "sha256", cfg.integrity.sha256, "integrity", err) ||
            !readOptBool(ig, "sha384", cfg.integrity.sha384, "integrity", err) ||
            !readOptBool(ig, "sha512", cfg.integrity.sha512, "integrity", err) ||
            !readOptBool(ig, "cryptographic_verification", cfg.integrity.cryptographicVerification, "integrity", err) ||
            !readOptBool(ig, "verify_sections", cfg.integrity.verifySections, "integrity", err) ||
            !readOptBool(ig, "verify_modules", cfg.integrity.verifyModules, "integrity", err) ||
            !readOptBool(ig, "verify_config", cfg.integrity.verifyConfig, "integrity", err) ||
            !readOptBool(ig, "runtime_monitoring", cfg.integrity.runtimeMonitoring, "integrity", err) ||
            !readOptU32(ig, "verify_interval_ms", cfg.integrity.verifyIntervalMs, 1000, 300000, "integrity", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
    }

    if (j.contains("blacklist")) {
        const auto& bl = j["blacklist"];
        if (!checkAllowedKeys(bl, {"enabled", "policy", "match_mode", "case_sensitive",
                                   "blocked_usernames", "blocked_computer_names",
                                   "blocked_file_paths", "blocked_process_names",
                                   "blocked_registry_keys", "blocked_env_vars"}, "blacklist", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (!readOptBool(bl, "enabled", cfg.blacklist.enabled, "blacklist", err) ||
            !readOptPolicy(bl, "policy", cfg.blacklist.policy, "blacklist", err) ||
            !readOptString(bl, "match_mode", cfg.blacklist.matchMode, "blacklist", err) ||
            !readOptBool(bl, "case_sensitive", cfg.blacklist.caseSensitive, "blacklist", err) ||
            !readOptStringList(bl, "blocked_usernames", cfg.blacklist.blockedUsernames, "blacklist", err) ||
            !readOptStringList(bl, "blocked_computer_names", cfg.blacklist.blockedComputerNames, "blacklist", err) ||
            !readOptStringList(bl, "blocked_file_paths", cfg.blacklist.blockedFilePaths, "blacklist", err) ||
            !readOptStringList(bl, "blocked_process_names", cfg.blacklist.blockedProcessNames, "blacklist", err) ||
            !readOptStringList(bl, "blocked_registry_keys", cfg.blacklist.blockedRegistryKeys, "blacklist", err) ||
            !readOptStringList(bl, "blocked_env_vars", cfg.blacklist.blockedEnvVars, "blacklist", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (cfg.blacklist.matchMode != "any" && cfg.blacklist.matchMode != "all") {
            return Expected<ProtectionConfig>::Fail("blacklist.match_mode must be 'any' or 'all'");
        }
    }

    if (j.contains("windows_compatibility")) {
        const auto& wc = j["windows_compatibility"];
        if (!checkAllowedKeys(wc, {"enabled", "policy", "min_version_preset", "custom_min_build",
                                   "required_arch", "detect_version_spoofing"}, "windows_compatibility", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (!readOptBool(wc, "enabled", cfg.windowsCompatibility.enabled, "windows_compatibility", err) ||
            !readOptPolicy(wc, "policy", cfg.windowsCompatibility.policy, "windows_compatibility", err) ||
            !readOptString(wc, "min_version_preset", cfg.windowsCompatibility.minVersionPreset, "windows_compatibility", err) ||
            !readOptU32(wc, "custom_min_build", cfg.windowsCompatibility.customMinBuild, 10240, 65535, "windows_compatibility", err) ||
            !readOptString(wc, "required_arch", cfg.windowsCompatibility.requiredArch, "windows_compatibility", err) ||
            !readOptBool(wc, "detect_version_spoofing", cfg.windowsCompatibility.detectVersionSpoofing, "windows_compatibility", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (cfg.windowsCompatibility.requiredArch != "any" &&
            cfg.windowsCompatibility.requiredArch != "x64" &&
            cfg.windowsCompatibility.requiredArch != "arm64") {
            return Expected<ProtectionConfig>::Fail("windows_compatibility.required_arch must be any, x64, or arm64");
        }
    }

    if (j.contains("internet_requirement")) {
        const auto& net = j["internet_requirement"];
        if (!checkAllowedKeys(net, {"enabled", "policy", "probe_url", "timeout_ms"}, "internet_requirement", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (!readOptBool(net, "enabled", cfg.internetRequirement.enabled, "internet_requirement", err) ||
            !readOptPolicy(net, "policy", cfg.internetRequirement.policy, "internet_requirement", err) ||
            !readOptString(net, "probe_url", cfg.internetRequirement.probeUrl, "internet_requirement", err) ||
            !readOptU32(net, "timeout_ms", cfg.internetRequirement.timeoutMs, 1000, 15000, "internet_requirement", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
    }

    if (j.contains("instance_control")) {
        const auto& ic = j["instance_control"];
        if (!checkAllowedKeys(ic, {"scope", "max_instances", "instance_identity", "duplicate_action",
                                   "custom_message", "enable_stale_recovery"}, "instance_control", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (!readOptString(ic, "scope", cfg.instanceControl.scope, "instance_control", err) ||
            !readOptU32(ic, "max_instances", cfg.instanceControl.maxInstances, 1, 64, "instance_control", err) ||
            !readOptString(ic, "instance_identity", cfg.instanceControl.instanceIdentity, "instance_control", err) ||
            !readOptString(ic, "duplicate_action", cfg.instanceControl.duplicateAction, "instance_control", err) ||
            !readOptString(ic, "custom_message", cfg.instanceControl.customMessage, "instance_control", err) ||
            !readOptBool(ic, "enable_stale_recovery", cfg.instanceControl.enableStaleRecovery, "instance_control", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        static const std::set<std::string> kScopes = {"unlimited", "per_user", "per_session", "system_wide", "custom_limit"};
        static const std::set<std::string> kDupActs = {"block_new", "notify_existing", "activate_existing", "exit_silently", "custom_message"};
        if (!kScopes.count(cfg.instanceControl.scope)) return Expected<ProtectionConfig>::Fail("Invalid instance_control.scope");
        if (!kDupActs.count(cfg.instanceControl.duplicateAction)) return Expected<ProtectionConfig>::Fail("Invalid instance_control.duplicate_action");
    }

    if (j.contains("webhooks")) {
        const auto& wh = j["webhooks"];
        if (!checkAllowedKeys(wh, {"enabled", "summary_interval_ms", "endpoints"}, "webhooks", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (!readOptBool(wh, "enabled", cfg.webhooks.enabled, "webhooks", err) ||
            !readOptU32(wh, "summary_interval_ms", cfg.webhooks.summaryIntervalMs, 1000, 3600000, "webhooks", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (wh.contains("endpoints")) {
            if (!wh["endpoints"].isArray()) return Expected<ProtectionConfig>::Fail("webhooks.endpoints must be an array");
            for (const auto& ej : wh["endpoints"].asArray()) {
                if (!checkAllowedKeys(ej, {"id", "display_name", "provider", "enabled",
                                           "encrypted_url_b64", "sealed_url", "template_kind", "custom_template",
                                           "delivery_modes", "event_filters", "max_retries", "timeout_ms",
                                           "cooldown_ms", "rate_limit_per_min", "block_private_networks"},
                                      "webhooks.endpoint", err)) {
                    return Expected<ProtectionConfig>::Fail(err);
                }
                WebhookEndpointConfig ep;
                if (!readOptString(ej, "id", ep.id, "webhooks.endpoint", err) ||
                    !readOptString(ej, "display_name", ep.displayName, "webhooks.endpoint", err) ||
                    !readOptString(ej, "provider", ep.provider, "webhooks.endpoint", err) ||
                    !readOptBool(ej, "enabled", ep.enabled, "webhooks.endpoint", err) ||
                    !readOptString(ej, "encrypted_url_b64", ep.encryptedUrlB64, "webhooks.endpoint", err) ||
                    !readOptString(ej, "sealed_url", ep.transientUrl, "webhooks.endpoint", err) ||
                    !readOptString(ej, "template_kind", ep.templateKind, "webhooks.endpoint", err) ||
                    !readOptString(ej, "custom_template", ep.customTemplate, "webhooks.endpoint", err) ||
                    !readOptStringList(ej, "delivery_modes", ep.deliveryModes, "webhooks.endpoint", err) ||
                    !readOptStringList(ej, "event_filters", ep.eventFilters, "webhooks.endpoint", err) ||
                    !readOptU32(ej, "max_retries", ep.maxRetries, 0, 5, "webhooks.endpoint", err) ||
                    !readOptU32(ej, "timeout_ms", ep.timeoutMs, 1000, 30000, "webhooks.endpoint", err) ||
                    !readOptU32(ej, "cooldown_ms", ep.cooldownMs, 0, 60000, "webhooks.endpoint", err) ||
                    !readOptU32(ej, "rate_limit_per_min", ep.rateLimitPerMin, 1, 120, "webhooks.endpoint", err) ||
                    !readOptBool(ej, "block_private_networks", ep.blockPrivateNetworks, "webhooks.endpoint", err)) {
                    return Expected<ProtectionConfig>::Fail(err);
                }
                static const std::set<std::string> kProviders = {"discord", "slack", "teams", "generic"};
                if (!kProviders.count(ep.provider)) return Expected<ProtectionConfig>::Fail("Unsupported webhook provider: " + ep.provider);
                cfg.webhooks.endpoints.push_back(std::move(ep));
            }
        }
    }

    if (j.contains("process_protection")) {
        auto pp = ProcessProtectionConfig::fromJsonStrict(j["process_protection"]);
        if (!pp) return Expected<ProtectionConfig>::Fail(pp.error);
        cfg.processProtection = std::move(pp.value);
    }

    if (j.contains("child_process_protection")) {
        auto cp = ChildProcessProtectionConfig::fromJsonStrict(j["child_process_protection"]);
        if (!cp) return Expected<ProtectionConfig>::Fail(cp.error);
        cfg.childProcessProtection = std::move(cp.value);
    }

    if (j.contains("kernel_driver")) {
        const auto& kd = j["kernel_driver"];
        if (!checkAllowedKeys(kd, {"enabled", "policy", "driver_path", "auto_install_service",
                                   "strip_process_handles", "strip_thread_handles",
                                   "protect_child_processes", "audit_image_loads",
                                   "allow_system_peers", "require_driver_active"}, "kernel_driver", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
        if (!readOptBool(kd, "enabled", cfg.kernelDriver.enabled, "kernel_driver", err) ||
            !readOptPolicy(kd, "policy", cfg.kernelDriver.policy, "kernel_driver", err) ||
            !readOptString(kd, "driver_path", cfg.kernelDriver.driverPath, "kernel_driver", err) ||
            !readOptBool(kd, "auto_install_service", cfg.kernelDriver.autoInstallService, "kernel_driver", err) ||
            !readOptBool(kd, "strip_process_handles", cfg.kernelDriver.stripProcessHandles, "kernel_driver", err) ||
            !readOptBool(kd, "strip_thread_handles", cfg.kernelDriver.stripThreadHandles, "kernel_driver", err) ||
            !readOptBool(kd, "protect_child_processes", cfg.kernelDriver.protectChildProcesses, "kernel_driver", err) ||
            !readOptBool(kd, "audit_image_loads", cfg.kernelDriver.auditImageLoads, "kernel_driver", err) ||
            !readOptBool(kd, "allow_system_peers", cfg.kernelDriver.allowSystemPeers, "kernel_driver", err) ||
            !readOptBool(kd, "require_driver_active", cfg.kernelDriver.requireDriverActive, "kernel_driver", err)) {
            return Expected<ProtectionConfig>::Fail(err);
        }
    }

    return Expected<ProtectionConfig>::Ok(std::move(cfg));
}

Json AssessmentFinding::toJson() const {
    Json j = Json::object();
    j["id"] = id;
    j["module"] = module;
    j["name"] = name;
    j["triggered"] = triggered;
    j["confidence"] = static_cast<int64_t>(confidence);
    j["severity"] = severity;
    j["explanation"] = explanation;
    j["evidence"] = evidence;
    return j;
}

Json ModuleAssessmentResult::toJson() const {
    Json j = Json::object();
    j["module"] = module;
    j["enabled"] = enabled;
    j["passed"] = passed;
    j["blocked"] = blocked;
    j["confidenceScore"] = static_cast<int64_t>(confidenceScore);
    j["policy"] = policy;
    j["summary"] = summary;
    Json arr = Json::array();
    for (const auto& f : findings) arr.push_back(f.toJson());
    j["findings"] = std::move(arr);
    return j;
}

Json ProtectionAssessmentReport::toJson() const {
    Json j = Json::object();
    j["allowed"] = allowed;
    j["timestamp"] = timestamp;
    Json br = Json::array();
    for (const auto& r : blockReasons) br.push_back(r);
    j["blockReasons"] = std::move(br);
    Json wr = Json::array();
    for (const auto& w : warnings) wr.push_back(w);
    j["warnings"] = std::move(wr);
    Json ms = Json::array();
    for (const auto& m : modules) ms.push_back(m.toJson());
    j["modules"] = std::move(ms);
    return j;
}

} // namespace dp
