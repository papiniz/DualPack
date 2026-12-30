#include "tests/TestHarness.hpp"
#include "bundler/BundlerEngine.hpp"
#include "core/Paths.hpp"
#include "process/ProcessManager.hpp"
#include "protection/EventBus.hpp"
#include "protection/PlaceholderEngine.hpp"
#include "protection/ProcessAccessAudit.hpp"
#include "pe/PeAnalyzer.hpp"
#include "protection/KernelDriverClient.hpp"
#include "protection/ProcessIntegrityMonitor.hpp"
#include "protection/ProcessProtection.hpp"
#include "protection/ProcessSecurityPolicy.hpp"
#include "runtime/RuntimeEngine.hpp"

#include <Windows.h>
#include <algorithm>
#include <filesystem>
#include <vector>

DP_TEST(ProcProt_IdentityPidReuseAndAccessAudit) {
    auto id = dp::ProcessProtection::captureIdentity(nullptr, true);
    DP_ASSERT(id.pid == GetCurrentProcessId());
    DP_ASSERT(id.creationTime100ns != 0 && !id.creationTimestampIso.empty());
    DP_ASSERT(!id.executablePath.empty() && !id.imageSha256.empty());
    DP_ASSERT(!id.userSid.empty() && !id.architecture.empty());

    // Exact identity matches
    DP_ASSERT(dp::ProcessProtection::verifyIdentityMatch(id, id));

    // PID reuse simulation: same PID, different creation timestamp -> MUST NOT match!
    auto reusedPid = id;
    reusedPid.creationTime100ns += 1000000ULL;
    DP_ASSERT(!dp::ProcessProtection::verifyIdentityMatch(id, reusedPid));

    // Access rights classification covers all documented Windows process rights
    auto rights = dp::ProcessAccessAudit::classifyProcessAccessMask(
        PROCESS_ALL_ACCESS | PROCESS_VM_READ | PROCESS_VM_WRITE |
        PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE | PROCESS_SUSPEND_RESUME);
    auto hasRight = [&](const char* r) { return std::find(rights.begin(), rights.end(), r) != rights.end(); };
    DP_ASSERT(hasRight("PROCESS_ALL_ACCESS"));
    DP_ASSERT(hasRight("PROCESS_VM_READ") && hasRight("PROCESS_VM_WRITE") && hasRight("PROCESS_VM_OPERATION"));
    DP_ASSERT(hasRight("PROCESS_CREATE_THREAD") && hasRight("PROCESS_DUP_HANDLE") && hasRight("PROCESS_SUSPEND_RESUME"));

    // Live DACL & handle audit
    auto audit = dp::ProcessAccessAudit::auditProcessHandle(nullptr);
    DP_ASSERT(audit.daclPresent && audit.openHandleCount > 0 && !audit.ownerSid.empty());
    DP_ASSERT(!audit.entries.empty());

    // Safe user-mode DACL hardening succeeds without breaking own process operations
    DP_ASSERT(dp::ProcessAccessAudit::applySafeUserModeDacl(nullptr).ok);
    auto postAudit = dp::ProcessAccessAudit::auditProcessHandle(nullptr);
    DP_ASSERT(postAudit.daclPresent && !postAudit.broadNonOwnerAccessDetected);
}

DP_TEST(ProcProt_PolicyPlaceholdersEventsAndAssessment) {
    // Verify all 10 new process placeholders are registered & renderable
    DP_ASSERT(dp::PlaceholderEngine::supportedPlaceholders().size() >= 52);
    const std::string tmpl =
        "{process_id}|{process_name}|{process_path}|{process_architecture}|{process_integrity}|"
        "{process_protection_status}|{process_detection}|{process_creation_time}|{process_parent}|{process_session}";
    DP_ASSERT(dp::PlaceholderEngine::validateTemplate(tmpl).ok);

    // Process protection config strict validation
    auto goodJson = dp::Json::parse(R"({
        "process_protection": {
            "enabled": true,
            "mode": "enforce",
            "identity_validation": true,
            "handle_security_audit": true,
            "memory_integrity": true,
            "module_integrity": true,
            "executable_integrity": true,
            "child_process_policy": "inherit",
            "event_reporting": true
        },
        "child_process_protection": {
            "enabled": true,
            "inherit_parent_policy": true,
            "identity_validation": true,
            "executable_integrity": true,
            "memory_integrity": true,
            "module_integrity": true,
            "lifecycle_monitoring": true,
            "unexpected_termination_detection": true
        }
    })");
    DP_ASSERT(goodJson.ok);
    auto cfgExp = dp::ProtectionConfig::fromJsonStrict(goodJson.value);
    DP_ASSERT(cfgExp.ok && cfgExp.value.processProtection.enabled && cfgExp.value.childProcessProtection.enabled);

    // Invalid process_protection mode rejected
    auto badMode = dp::Json::parse(R"({"process_protection": {"enabled": true, "mode": "kernel_ppl"}})");
    DP_ASSERT(badMode.ok && !dp::ProtectionConfig::fromJsonStrict(badMode.value).ok);

    // Live evaluation passes & emits ProcessProtectionInitialized + ProcessIdentityVerified on EventBus
    std::vector<std::string> seenEvents;
    auto subId = dp::ProtectionEventBus::instance().subscribe([&](const dp::ProtectionEvent& e) {
        seenEvents.push_back(e.eventType);
    });
    auto evalRes = dp::ProcessProtection::evaluateLive(cfgExp.value.processProtection);
    dp::ProtectionEventBus::instance().unsubscribe(subId);
    DP_ASSERT(evalRes.passed && !evalRes.blocked);
    DP_ASSERT(std::find(seenEvents.begin(), seenEvents.end(), "ProcessProtectionInitialized") != seenEvents.end());
    DP_ASSERT(std::find(seenEvents.begin(), seenEvents.end(), "ProcessIdentityVerified") != seenEvents.end());

    // Identity mismatch (simulated PID reuse) must fail & block under enforce mode
    auto wrongId = dp::ProcessProtection::captureIdentity(nullptr, false);
    wrongId.creationTime100ns += 50000ULL;
    auto mismatchRes = dp::ProcessProtection::evaluateLive(cfgExp.value.processProtection, {}, &wrongId);
    DP_ASSERT(!mismatchRes.passed && mismatchRes.blocked);
}

DP_TEST(ProcProt_ChildProcessLifecycleRaceFreeSecurityAndEndToEnd) {
    // 1. Atomic race-free ChildSecurityAttributes + ProcessManager CREATE_SUSPENDED registration
    dp::ChildSecurityAttributes childSa;
    DP_ASSERT(childSa.initializeSafeUserMode());

    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto workDir = std::filesystem::temp_directory_path() / L"dp_e2e_child_prot";
    std::filesystem::remove_all(workDir);
    std::filesystem::create_directories(workDir);

    auto markerA = workDir / L"cp_a.txt";
    auto markerB = workDir / L"cp_b.txt";
    auto outExe = workDir / L"ChildProtectedBundle.exe";

    // Test direct race-free ProcessManager launch with ChildSecurityAttributes & onBeforeResume registration
    {
        dp::ChildProcessProtectionConfig cCfg;
        cCfg.enabled = true;
        dp::ChildProcessProtectionManager::globalInstance().reset(cCfg, "DirectTestPolicy");

        dp::ProcessManager pm;
        DWORD pid = 0;
        bool registeredBeforeResume = false;
        auto hExp = pm.startProcess(
            buildDir / L"test_payload_a.exe",
            L"--marker=\"" + markerA.wstring() + L"\"",
            workDir,
            true,
            pid,
            2000,
            static_cast<SECURITY_ATTRIBUTES*>(childSa.securityAttributesPtr()),
            [&](HANDLE hChild, DWORD childPid) {
                auto rec = dp::ChildProcessProtectionManager::globalInstance().registerChild(
                    0, "test_payload_a.exe", hChild, childPid, buildDir / L"test_payload_a.exe");
                registeredBeforeResume = (rec.identity.pid == childPid && rec.integrityStatus == "Valid");
            });
        DP_ASSERT(hExp.ok && registeredBeforeResume);
        auto lr = dp::ProcessManager::waitForProcess(hExp.value, pid);
        DP_ASSERT(lr.exited && lr.exitCode == 0);
        DP_ASSERT(std::filesystem::exists(markerA));

        // Simulate unexpected abnormal exit code (0xC0000005 access violation) -> ChildProcessUnexpectedTermination
        bool sawUnexpectedTerm = false;
        auto sub = dp::ProtectionEventBus::instance().subscribe([&](const dp::ProtectionEvent& ev) {
            if (ev.eventType == "ChildProcessUnexpectedTermination") sawUnexpectedTerm = true;
        });
        dp::ChildProcessProtectionManager::globalInstance().recordChildExit(0, 0xC0000005UL, true);
        dp::ProtectionEventBus::instance().unsubscribe(sub);
        DP_ASSERT(sawUnexpectedTerm);

        // Launch failure tracking
        dp::ChildProcessProtectionManager::globalInstance().recordLaunchFailure(1, "missing.exe", "File not found");
        auto recs = dp::ChildProcessProtectionManager::globalInstance().snapshotRecords();
        DP_ASSERT(recs.size() == 2 && recs[1].runtimeStatus == "launch_failed");
        std::filesystem::remove(markerA);
    }

    // 2. End-to-end dual-EXE bundle with ProcessProtection + ChildProcessProtection inheritance
    dp::BuildRequest req;
    req.runtimeStubPath = buildDir / L"DualPackRuntime.exe";
    req.outputExePath = outExe;
    req.profile = dp::ProtectionProfileKind::Balanced;
    req.protectionPolicy.processProtection.enabled = true;
    req.protectionPolicy.processProtection.mode = "enforce";
    req.protectionPolicy.processProtection.childProcessPolicy = "inherit";
    req.protectionPolicy.childProcessProtection.enabled = true;
    req.protectionPolicy.childProcessProtection.inheritParentPolicy = true;
    req.payloads = {
        {buildDir / L"test_payload_a.exe", "", "", "", "--marker=\"" + dp::wideToUtf8(markerA.wstring()) + "\""},
        {buildDir / L"test_payload_b.exe", "", "", "", "--marker=\"" + dp::wideToUtf8(markerB.wstring()) + "\""}
    };

    auto bRep = dp::BundlerEngine::build(req);
    DP_ASSERT(bRep.success);

    auto rtRep = dp::RuntimeEngine::executeBundle(outExe, "", true);
    DP_ASSERT(rtRep.success && rtRep.cleanupCompleted);
    DP_ASSERT(std::filesystem::exists(markerA) && std::filesystem::exists(markerB));

    auto childRecs = dp::ChildProcessProtectionManager::globalInstance().snapshotRecords();
    DP_ASSERT(childRecs.size() == 2);
    DP_ASSERT(childRecs[0].identity.pid != 0 && childRecs[1].identity.pid != 0);
    DP_ASSERT(childRecs[0].identity.creationTime100ns != 0 && childRecs[1].identity.creationTime100ns != 0);
    DP_ASSERT(childRecs[0].runtimeStatus == "exited" && childRecs[1].runtimeStatus == "exited");

    std::filesystem::remove_all(workDir);
}

DP_TEST(KernelProt_OptionalDriverBinaryPolicyAndGracefulFallback) {
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto sysPath = buildDir / L"DualPackProtector.sys";

    // 1. Verify optional DualPackProtector.sys binary exists and is a valid x64 Native PE
    DP_ASSERT(std::filesystem::exists(sysPath));
    auto pe = dp::PeAnalyzer::analyzeFile(sysPath);
    DP_ASSERT(pe.isValidPe && pe.isDriver);
    DP_ASSERT(pe.architecture == "x64");
    DP_ASSERT(pe.subsystem == "Native (Driver)");

    // 2. Verify strict JSON roundtrip and rejection of unknown keys for kernel_driver
    dp::ProtectionConfig cfg;
    DP_ASSERT(!cfg.kernelDriver.enabled); // Fully optional by default
    cfg.kernelDriver.enabled = true;
    cfg.kernelDriver.policy = dp::PolicyAction::Enforce;
    cfg.kernelDriver.driverPath = dp::wideToUtf8(sysPath.wstring());
    cfg.kernelDriver.stripProcessHandles = true;
    cfg.kernelDriver.stripThreadHandles = true;
    cfg.kernelDriver.protectChildProcesses = true;
    cfg.kernelDriver.auditImageLoads = true;
    cfg.kernelDriver.requireDriverActive = false;

    auto j = cfg.toJson();
    auto parsed = dp::ProtectionConfig::fromJsonStrict(j);
    DP_ASSERT(parsed);
    DP_ASSERT(parsed.value.kernelDriver.enabled);
    DP_ASSERT(parsed.value.kernelDriver.policy == dp::PolicyAction::Enforce);
    DP_ASSERT(parsed.value.kernelDriver.protectChildProcesses);

    j["kernel_driver"]["bogus_unknown_key"] = true;
    auto bad = dp::ProtectionConfig::fromJsonStrict(j);
    DP_ASSERT(!bad);

    // 3. Host environment inspection reports honest status
    auto env = dp::KernelDriverClient::queryHostEnvironment(dp::wideToUtf8(sysPath.wstring()));
    DP_ASSERT(env.driverBinaryExists);
    DP_ASSERT(!env.serviceState.empty());

    // 4. Disabled by default -> passes cleanly
    dp::KernelDriverPolicyConfig offCfg;
    auto offRes = dp::KernelDriverClient::globalInstance().evaluatePolicy(offCfg);
    DP_ASSERT(!offRes.enabled && offRes.passed && !offRes.blocked);

    // 5. Enabled with requireDriverActive=false -> gracefully falls back if driver isn't loaded
    auto fbRes = dp::KernelDriverClient::globalInstance().evaluatePolicy(cfg.kernelDriver);
    DP_ASSERT(fbRes.enabled && fbRes.passed && !fbRes.blocked);

    // 6. Enabled with requireDriverActive=true + Enforce -> blocks cleanly when driver is not running
    if (!dp::KernelDriverClient::globalInstance().isConnected()) {
        cfg.kernelDriver.requireDriverActive = true;
        auto reqRes = dp::KernelDriverClient::globalInstance().evaluatePolicy(cfg.kernelDriver);
        DP_ASSERT(reqRes.enabled && !reqRes.passed && reqRes.blocked);
    }

    // 7. End-to-end bundle build with Kernel Protection enabled embeds DualPackProtector.sys inside .dpvm
    //    and auto-elevates UAC manifest to requireAdministrator when autoInstallService is enabled.
    auto workDir = std::filesystem::temp_directory_path() / L"dp_test_kernel_embed";
    std::filesystem::remove_all(workDir);
    std::filesystem::create_directories(workDir);
    auto outExe = workDir / L"kernel_embedded_bundle.exe";
    auto markerA = workDir / L"k_a.txt";
    auto markerB = workDir / L"k_b.txt";

    dp::BuildRequest req;
    req.runtimeStubPath = buildDir / L"DualPackRuntime.exe";
    req.outputExePath = outExe;
    req.profile = dp::ProtectionProfileKind::Balanced;
    req.protectionPolicy.kernelDriver.enabled = true;
    req.protectionPolicy.kernelDriver.policy = dp::PolicyAction::Enforce;
    req.protectionPolicy.kernelDriver.autoInstallService = true;
    req.protectionPolicy.kernelDriver.requireDriverActive = false;
    req.payloads = {
        {buildDir / L"test_payload_a.exe", "", "", "", "--marker=\"" + dp::wideToUtf8(markerA.wstring()) + "\""},
        {buildDir / L"test_payload_b.exe", "", "", "", "--marker=\"" + dp::wideToUtf8(markerB.wstring()) + "\""}
    };

    auto bRep = dp::BundlerEngine::build(req);
    DP_ASSERT(bRep.success);
    DP_ASSERT(bRep.executionLevel == "requireAdministrator");

    // Verify embedded bundle executes cleanly (falling back gracefully if test-signing/elevation is absent)
    auto rtRep = dp::RuntimeEngine::executeBundle(outExe, "", true);
    DP_ASSERT(rtRep.success && rtRep.cleanupCompleted);
    DP_ASSERT(std::filesystem::exists(markerA) && std::filesystem::exists(markerB));

    std::filesystem::remove_all(workDir);
}
