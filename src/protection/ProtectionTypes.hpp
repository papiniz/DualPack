#pragma once

#include "core/Json.hpp"
#include "core/Result.hpp"
#include "protection/ProcessSecurityPolicy.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace dp {

enum class PolicyAction : uint8_t {
    Audit = 0,     // Record diagnostics only, never block
    Warn = 1,      // Record warning, do not block
    Enforce = 2,   // Block execution when threshold/policy is violated
    Terminate = 3  // Terminate running session on critical runtime violation
};

const char* policyActionName(PolicyAction a);
Expected<PolicyAction> policyActionFromName(const std::string& s);

enum class IntegrityState : uint8_t {
    Valid = 0,
    Modified = 1,
    Missing = 2,
    Unexpected = 3,
    Unavailable = 4,
    VerificationFailed = 5,
    NotApplicable = 6
};

const char* integrityStateName(IntegrityState st);

struct AntiSandboxConfig {
    bool enabled = false;
    PolicyAction policy = PolicyAction::Audit;
    uint32_t minConfidenceToBlock = 70; // 1..100; prevents single-signal false positives
    bool checkHardwareConsistency = true;
    bool checkSystemConfig = true;
    bool checkHypervisorArtifacts = true;
};

struct AntiDebuggerConfig {
    bool enabled = false;
    PolicyAction policy = PolicyAction::Audit;
    bool allowInDevEnv = true; // Respects DUALPACK_ALLOW_DEBUGGER=1
    bool checkUserModeApi = true;
    bool checkRemoteDebugger = true;
    bool checkHardwareBreakpoints = true;
};

struct AntiDumperConfig {
    bool enabled = false;
    PolicyAction policy = PolicyAction::Audit;
    bool checkExecutableSections = true;
    bool checkLoadedModules = true;
    bool checkImageHeaders = true;
};

struct VmHardenedLoaderConfig {
    bool enabled = false;
    PolicyAction policy = PolicyAction::Audit;
    uint32_t minIndependentEvidence = 2; // Requires >=2 independent markers/contexts
    bool scanLoadedDrivers = true;
    bool scanServicesRegistry = true;
    std::string signatureDbPath; // Optional external JSON signature DB override
};

struct PlatformRequirementSpec {
    bool enabled = false;
    bool required = false;
};

struct PlatformSecurityConfig {
    PlatformRequirementSpec hvci{};
    PlatformRequirementSpec tpm20{};
    PlatformRequirementSpec ftpm{};
    PlatformRequirementSpec secureBoot{};
    PlatformRequirementSpec iommu{};
    PlatformRequirementSpec vbs{};
    PlatformRequirementSpec memoryIntegrity{};

    bool anyEnabled() const noexcept {
        return hvci.enabled || tpm20.enabled || ftpm.enabled ||
               secureBoot.enabled || iommu.enabled || vbs.enabled || memoryIntegrity.enabled;
    }
};

struct IntegrityEngineConfig {
    bool enabled = true;
    PolicyAction policy = PolicyAction::Audit;
    bool crc32 = true;
    bool crc64 = true;
    bool sha256 = true;
    bool sha384 = false;
    bool sha512 = false;
    bool cryptographicVerification = true;
    bool verifySections = true;
    bool verifyModules = true;
    bool verifyConfig = true;
    bool runtimeMonitoring = false;
    uint32_t verifyIntervalMs = 10000; // 1000..300000 ms
};

struct BlacklistConfig {
    bool enabled = false;
    PolicyAction policy = PolicyAction::Enforce;
    std::string matchMode = "any"; // "any" (OR) or "all" (AND across populated categories)
    bool caseSensitive = false;
    std::vector<std::string> blockedUsernames;
    std::vector<std::string> blockedComputerNames;
    std::vector<std::string> blockedFilePaths;     // Supports %ENV% expansion
    std::vector<std::string> blockedProcessNames;
    std::vector<std::string> blockedRegistryKeys;  // HKLM\... or HKCU\...
    std::vector<std::string> blockedEnvVars;       // NAME or NAME=VALUE
};

struct WindowsCompatPolicyConfig {
    bool enabled = false;
    PolicyAction policy = PolicyAction::Enforce;
    std::string minVersionPreset = "win10_1809";
    uint32_t customMinBuild = 17763;
    std::string requiredArch = "any"; // "any", "x64", "arm64"
    bool detectVersionSpoofing = true;
};

struct InternetPolicyConfig {
    bool enabled = false;
    PolicyAction policy = PolicyAction::Enforce;
    std::string probeUrl = "https://www.msftconnecttest.com/connecttest.txt";
    uint32_t timeoutMs = 4000;
};

struct InstanceControlPolicyConfig {
    std::string scope = "unlimited"; // "unlimited", "per_user", "per_session", "system_wide", "custom_limit"
    uint32_t maxInstances = 1;
    std::string instanceIdentity;
    std::string duplicateAction = "block_new"; // "block_new", "notify_existing", "activate_existing", "exit_silently", "custom_message"
    std::string customMessage = "Another instance of this application is already running.";
    bool enableStaleRecovery = true;
};

struct WebhookEndpointConfig {
    std::string id;
    std::string displayName;
    std::string provider = "discord"; // "discord", "slack", "teams", "generic"
    bool enabled = false;
    // URL stored encrypted (base64 DPAPI blob for UI storage, or sealed inside encrypted bundle manifest; NEVER plaintext on disk/export).
    std::string encryptedUrlB64;
    // Ephemeral runtime-only plaintext URL (cleared on export/save unless sealed into bundle manifest)
    std::string transientUrl;
    std::string templateKind = "startup"; // "startup", "integrity_violation", "launch_failed", "custom"
    std::string customTemplate;
    std::vector<std::string> deliveryModes; // "startup", "failure", "selected_events", "summary", "every_detection", "critical_only"
    std::vector<std::string> eventFilters;  // ApplicationStarted, ProtectionViolation, etc.
    uint32_t maxRetries = 2;
    uint32_t timeoutMs = 5000;
    uint32_t cooldownMs = 1000;
    uint32_t rateLimitPerMin = 20;
    bool blockPrivateNetworks = true; // SSRF protection: blocks localhost/127.x/10.x/172.16-31.x/192.168.x/169.254.x
};

struct WebhookCenterConfig {
    bool enabled = false;
    uint32_t summaryIntervalMs = 30000;
    std::vector<WebhookEndpointConfig> endpoints;
};

struct KernelDriverPolicyConfig {
    bool enabled = false; // Fully optional: disabled by default
    PolicyAction policy = PolicyAction::Audit;
    std::string driverPath; // Empty = DualPackProtector.sys next to executable
    bool autoInstallService = false;
    bool stripProcessHandles = true;
    bool stripThreadHandles = true;
    bool protectChildProcesses = true;
    bool auditImageLoads = true;
    bool allowSystemPeers = true;
    bool requireDriverActive = false; // If false, falls back gracefully to user-mode ProcessProtection
};

struct ProtectionConfig {
    uint32_t schemaVersion = 1;
    std::string presetName = "Custom";
    AntiSandboxConfig antiSandbox;
    AntiDebuggerConfig antiDebugger;
    AntiDumperConfig antiDumper;
    VmHardenedLoaderConfig vmHardenedLoader;
    PlatformSecurityConfig platformRequirements;
    IntegrityEngineConfig integrity;
    BlacklistConfig blacklist;
    WindowsCompatPolicyConfig windowsCompatibility;
    InternetPolicyConfig internetRequirement;
    InstanceControlPolicyConfig instanceControl;
    WebhookCenterConfig webhooks;
    ProcessProtectionConfig processProtection;
    ChildProcessProtectionConfig childProcessProtection;
    KernelDriverPolicyConfig kernelDriver;

    Json toJson(bool stripWebhookSecrets = false) const;
    // Strict parser: rejects unknown keys, invalid types, or out-of-range values.
    static Expected<ProtectionConfig> fromJsonStrict(const Json& j);
};

struct AssessmentFinding {
    std::string id;
    std::string module;
    std::string name;
    bool triggered = false;
    uint32_t confidence = 0; // 0..100
    std::string severity = "info"; // "info", "suspicious", "definitive", "error"
    std::string explanation;
    std::string evidence;

    Json toJson() const;
};

struct ModuleAssessmentResult {
    std::string module;
    bool enabled = false;
    bool passed = true;
    bool blocked = false;
    uint32_t confidenceScore = 0; // 0..100 aggregate
    std::string policy;
    std::string summary;
    std::vector<AssessmentFinding> findings;

    Json toJson() const;
};

struct ProtectionAssessmentReport {
    bool allowed = true;
    std::string timestamp;
    std::vector<std::string> blockReasons;
    std::vector<std::string> warnings;
    std::vector<ModuleAssessmentResult> modules;

    Json toJson() const;
};

std::string currentUtcTimestampIso();

} // namespace dp
