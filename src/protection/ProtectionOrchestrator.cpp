#include "protection/ProtectionOrchestrator.hpp"
#include "protection/BlacklistEvaluator.hpp"
#include "protection/DebuggerAssessment.hpp"
#include "protection/DriverIdentity.hpp"
#include "protection/EnvironmentAssessment.hpp"
#include "protection/EventBus.hpp"
#include "protection/IntegrityEngine.hpp"
#include "protection/KernelDriverClient.hpp"
#include "protection/NetworkCheck.hpp"
#include "protection/PlatformSecurity.hpp"
#include "protection/ProcessProtection.hpp"
#include "protection/WindowsVersionEngine.hpp"

namespace dp {

namespace {

std::string eventTypeForModule(const std::string& mod) {
    if (mod == "windows_compatibility") return "WindowsVersionMismatch";
    if (mod == "platform_requirements") return "PlatformRequirementFailed";
    if (mod == "blacklist") return "BlacklistMatch";
    if (mod == "vmhardenedloader") return "VMHardenedLoaderDetection";
    if (mod == "anti_debugger") return "DebuggerAssessment";
    if (mod == "anti_sandbox") return "EnvironmentAssessment";
    if (mod == "integrity_and_memory") return "IntegrityMismatch";
    if (mod == "KernelDriver") return "KernelProtectionStatus";
    return "ProtectionViolation";
}

} // namespace

ProtectionAssessmentReport ProtectionOrchestrator::evaluateLive(
    const ProtectionConfig& cfg,
    const std::filesystem::path& exePath,
    const Sha256Digest* expectedConfigSha256) {
    ProtectionAssessmentReport rep;
    rep.timestamp = currentUtcTimestampIso();
    rep.allowed = true;

    auto absorb = [&](ModuleAssessmentResult mr) {
        if (mr.blocked) {
            rep.allowed = false;
            rep.blockReasons.push_back("[" + mr.module + "] " + mr.summary);
        } else if (mr.enabled && !mr.passed) {
            rep.warnings.push_back("[" + mr.module + "] " + mr.summary);
        }
        if (mr.enabled && !mr.passed) {
            ProtectionEvent ev;
            ev.eventType = eventTypeForModule(mr.module);
            ev.module = mr.module;
            ev.category = "protection";
            ev.severity = mr.blocked ? "critical" : "warning";
            ev.confidence = mr.confidenceScore;
            ev.evidence = mr.summary;
            ev.policy = mr.policy;
            ev.action = mr.blocked ? "blocked" : "warned";
            ProtectionEventBus::instance().publish(std::move(ev));
        }
        rep.modules.push_back(std::move(mr));
    };

    WindowsVersionConfig wvCfg;
    wvCfg.enabled = cfg.windowsCompatibility.enabled;
    wvCfg.policy = cfg.windowsCompatibility.policy;
    wvCfg.minVersionPreset = cfg.windowsCompatibility.minVersionPreset;
    wvCfg.customMinBuild = cfg.windowsCompatibility.customMinBuild;
    wvCfg.requiredArch = cfg.windowsCompatibility.requiredArch;
    wvCfg.detectVersionSpoofing = cfg.windowsCompatibility.detectVersionSpoofing;
    absorb(WindowsVersionEngine::evaluateLive(wvCfg));

    InternetRequirementConfig netCfg;
    netCfg.enabled = cfg.internetRequirement.enabled;
    netCfg.policy = cfg.internetRequirement.policy;
    netCfg.probeUrl = cfg.internetRequirement.probeUrl;
    netCfg.timeoutMs = cfg.internetRequirement.timeoutMs;
    absorb(NetworkCheck::evaluateLive(netCfg));
    absorb(EnvironmentAssessment::evaluateLive(cfg.antiSandbox));
    absorb(DebuggerAssessment::evaluateLive(cfg.antiDebugger));
    absorb(IntegrityEngine::evaluateMemoryAndAntiDumper(cfg.antiDumper, cfg.integrity, exePath, &cfg, expectedConfigSha256));
    absorb(DriverIdentity::evaluateLive(cfg.vmHardenedLoader));
    absorb(PlatformSecurity::evaluateLive(cfg.platformRequirements));
    absorb(BlacklistEvaluator::evaluateLive(cfg.blacklist));
    absorb(ProcessProtection::evaluateLive(cfg.processProtection, exePath));
    absorb(KernelDriverClient::globalInstance().evaluatePolicy(cfg.kernelDriver));

    return rep;
}

} // namespace dp
