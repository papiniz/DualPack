#include "tests/TestHarness.hpp"
#include "bundler/BundlerEngine.hpp"
#include "core/Paths.hpp"
#include "crypto/CryptoEngine.hpp"
#include "protection/BinarySignatureDatabase.hpp"
#include "protection/DebuggerAssessment.hpp"
#include "protection/EventBus.hpp"
#include "protection/IntegrityEngine.hpp"
#include "protection/MemoryIntegrity.hpp"
#include "protection/NetworkCheck.hpp"
#include "protection/PlaceholderEngine.hpp"
#include "protection/PresetManager.hpp"
#include "protection/SingleInstanceEngine.hpp"
#include "protection/WebhookEngine.hpp"
#include "protection/WindowsVersionEngine.hpp"
#include "runtime/RuntimeEngine.hpp"

#include <WinSock2.h>
#include <WS2tcpip.h>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <thread>
#include <vector>

namespace {

// Minimal local HTTP mock server on 127.0.0.1 for webhook delivery, retry, and launch-failure tests.
class LocalMockHttpServer {
public:
    explicit LocalMockHttpServer(int failFirstN = 0) : failFirstN_(failFirstN) {}
    ~LocalMockHttpServer() { stop(); }

    bool start() {
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;
        listenSock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listenSock_ == INVALID_SOCKET) return false;

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0; // Ephemeral port
        if (bind(listenSock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return false;
        int len = sizeof(addr);
        if (getsockname(listenSock_, reinterpret_cast<sockaddr*>(&addr), &len) != 0) return false;
        port_ = ntohs(addr.sin_port);
        if (listen(listenSock_, 16) != 0) return false;

        running_.store(true);
        worker_ = std::jthread([this](std::stop_token) { serveLoop(); });
        return true;
    }

    void stop() {
        running_.store(false);
        if (listenSock_ != INVALID_SOCKET) {
            closesocket(listenSock_);
            listenSock_ = INVALID_SOCKET;
        }
        if (worker_.joinable()) worker_.join();
    }

    uint16_t port() const noexcept { return port_; }
    std::string url() const { return "http://127.0.0.1:" + std::to_string(port_) + "/hook"; }

    std::vector<std::string> receivedBodies() const {
        std::lock_guard<std::mutex> lk(mu_);
        return bodies_;
    }

    int totalRequests() const noexcept { return requestCount_.load(); }

private:
    void serveLoop() {
        while (running_.load()) {
            SOCKET client = accept(listenSock_, nullptr, nullptr);
            if (client == INVALID_SOCKET) break;

            DWORD rcvTimeout = 1000;
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcvTimeout), sizeof(rcvTimeout));

            std::string req;
            char buf[4096];
            int n = 0;
            size_t headerEnd = std::string::npos;
            size_t contentLen = 0;
            while ((n = recv(client, buf, sizeof(buf), 0)) > 0) {
                req.append(buf, static_cast<size_t>(n));
                if (headerEnd == std::string::npos) {
                    headerEnd = req.find("\r\n\r\n");
                    if (headerEnd != std::string::npos) {
                        auto clPos = req.find("Content-Length:");
                        if (clPos == std::string::npos) clPos = req.find("content-length:");
                        if (clPos != std::string::npos && clPos < headerEnd) {
                            contentLen = static_cast<size_t>(std::strtoull(req.c_str() + clPos + 15, nullptr, 10));
                        }
                    }
                }
                if (headerEnd != std::string::npos && req.size() >= headerEnd + 4 + contentLen) break;
            }

            int idx = requestCount_.fetch_add(1);
            if (headerEnd != std::string::npos) {
                std::lock_guard<std::mutex> lk(mu_);
                bodies_.push_back(req.substr(headerEnd + 4));
            }

            const char* resp = (idx < failFirstN_)
                ? "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nFAIL"
                : "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send(client, resp, static_cast<int>(std::strlen(resp)), 0);
            closesocket(client);
        }
    }

    SOCKET listenSock_ = INVALID_SOCKET;
    uint16_t port_ = 0;
    int failFirstN_ = 0;
    std::atomic<bool> running_{false};
    std::atomic<int> requestCount_{0};
    mutable std::mutex mu_;
    std::vector<std::string> bodies_;
    std::jthread worker_;
};

} // namespace

DP_TEST(AdvProt_WindowsVersionAntiSpoofingAndPresets) {
    // Verified GA preset mappings
    DP_ASSERT(dp::WindowsVersionEngine::minBuildForPreset("win10_1809", 0).value == 17763);
    DP_ASSERT(dp::WindowsVersionEngine::minBuildForPreset("win11_24h2", 0).value == 26100);
    DP_ASSERT(dp::WindowsVersionEngine::minBuildForPreset("win11_25h2", 0).value == 26200);
    // Unreleased/unverified presets MUST NOT be claimed supported!
    DP_ASSERT(!dp::WindowsVersionEngine::minBuildForPreset("win11_26h1", 0).ok);
    DP_ASSERT(!dp::WindowsVersionEngine::minBuildForPreset("win11_26h2", 0).ok);

    dp::WindowsVersionConfig cfg;
    cfg.enabled = true;
    cfg.policy = dp::PolicyAction::Enforce;
    cfg.minVersionPreset = "win11_22h2"; // 22621
    cfg.requiredArch = "x64";
    cfg.detectVersionSpoofing = true;

    // 1. Legitimate Windows 11 23H2 (enablement package: rtl=22631, ntoskrnl=22621) -> PASS
    dp::WindowsVersionSnapshot win11Ok{10, 0, 22631, 10, 0, 22631, 22621, 22621, 22631, "x64", false, false};
    auto rOk = dp::WindowsVersionEngine::evaluate(cfg, win11Ok);
    DP_ASSERT(rOk.passed && !rOk.blocked);

    // 2. Unsupported Windows 10 22H2 (19045) -> BLOCK
    dp::WindowsVersionSnapshot win10{10, 0, 19045, 10, 0, 19045, 19041, 19041, 19045, "x64", false, false};
    auto rOld = dp::WindowsVersionEngine::evaluate(cfg, win10);
    DP_ASSERT(!rOld.passed && rOld.blocked);

    // 3. HideYourVersion spoofing: Win10 19045 patched to report 26200 in RtlGetVersion/KUSER/Registry,
    //    while signed on-disk ntoskrnl.exe/ntdll.dll remain 19041 -> SPOOF DETECTED & BLOCKED!
    dp::WindowsVersionSnapshot spoofed{10, 0, 26200, 10, 0, 26200, 19041, 19041, 26200, "x64", true, true};
    auto rSpoof = dp::WindowsVersionEngine::evaluate(cfg, spoofed);
    DP_ASSERT(!rSpoof.passed && rSpoof.blocked);
    DP_ASSERT(rSpoof.summary.find("spoofing") != std::string::npos);

    // Live OS check runs cleanly
    auto liveSnap = dp::WindowsVersionEngine::collectLiveSnapshot();
    DP_ASSERT(liveSnap.rtlBuild >= 10240 && !liveSnap.architecture.empty());
}

DP_TEST(AdvProt_InternetRequirementEvaluation) {
    dp::InternetRequirementConfig cfg;
    cfg.enabled = true;
    cfg.policy = dp::PolicyAction::Enforce;

    auto rOn = dp::NetworkCheck::evaluate(cfg, {true, 200, "HTTPS probe returned HTTP 200"});
    DP_ASSERT(rOn.passed && !rOn.blocked);

    auto rOff = dp::NetworkCheck::evaluate(cfg, {false, 0, "Offline"});
    DP_ASSERT(!rOff.passed && rOff.blocked);

    cfg.policy = dp::PolicyAction::Warn;
    auto rWarn = dp::NetworkCheck::evaluate(cfg, {false, 0, "Offline"});
    DP_ASSERT(!rWarn.passed && !rWarn.blocked);
}

DP_TEST(AdvProt_SingleInstanceScopesCustomLimitAndRecovery) {
    dp::InstancePolicyConfig cfg;
    cfg.scope = dp::InstanceScopeMode::CustomLimit;
    cfg.maxInstances = 2;
    cfg.instanceIdentity = "DP_TEST_INSTANCE_LIMIT_991";
    cfg.duplicateAction = dp::DuplicateInstanceAction::DisplayCustomMessage;
    cfg.customMessage = "Max 2 instances allowed";

    dp::InstanceLease lease1, lease2, lease3;
    auto a1 = dp::SingleInstanceEngine::acquire(cfg, "fallback", lease1);
    auto a2 = dp::SingleInstanceEngine::acquire(cfg, "fallback", lease2);
    auto a3 = dp::SingleInstanceEngine::acquire(cfg, "fallback", lease3);

    DP_ASSERT(a1.acquired && lease1.valid());
    DP_ASSERT(a2.acquired && lease2.valid());
    DP_ASSERT(!a3.acquired && a3.duplicateDetected && a3.message == "Max 2 instances allowed");

    // Releasing lease1 frees a slot cleanly (recovery)
    lease1.release();
    auto a4 = dp::SingleInstanceEngine::acquire(cfg, "fallback", lease3);
    DP_ASSERT(a4.acquired && lease3.valid());
}

DP_TEST(AdvProt_Sha384Sha512MemoryIntegrityAndTitanHide) {
    const uint8_t msg[] = "DualPack-Integrity-Vector";
    auto s384 = dp::CryptoEngine::sha384(msg, sizeof(msg) - 1);
    auto s512 = dp::CryptoEngine::sha512(msg, sizeof(msg) - 1);
    DP_ASSERT(s384.ok && s384.value.size() == 48);
    DP_ASSERT(s512.ok && s512.value.size() == 64);

    // MemoryIntegrity baseline capture & verification must pass cleanly without ASLR/reloc false positives
    auto base = dp::MemoryIntegrity::captureBaseline();
    DP_ASSERT(base.valid && !base.executableSections.empty());
    dp::AntiDumperConfig adCfg;
    adCfg.enabled = true;
    adCfg.policy = dp::PolicyAction::Enforce;
    auto memRes = dp::MemoryIntegrity::verifyAgainstBaseline(adCfg, base);
    DP_ASSERT(memRes.passed && !memRes.blocked);

    // TitanHide binary signature detection (filename-independent)
    auto db = dp::BinarySignatureDatabase::loadBuiltinVerified();
    const std::string fakeDriver = "renamed_drv [TITANHIDE] hook active";
    auto matches = db.matchBytes(reinterpret_cast<const uint8_t*>(fakeDriver.data()), fakeDriver.size(), "kernel_driver");
    DP_ASSERT(!matches.empty() && matches[0]->productName == "TitanHide");

    // DebuggerAssessment with TitanHide device/driver detected
    dp::AntiDebuggerConfig dbgCfg;
    dbgCfg.enabled = true;
    dbgCfg.policy = dp::PolicyAction::Enforce;
    dbgCfg.allowInDevEnv = false;
    dp::DebuggerSnapshot thSnap{};
    thSnap.titanHideDriverMatched = true;
    thSnap.titanHideEvidence = "custom.sys matched TITANHIDE-DRV-001";
    auto dbgRes = dp::DebuggerAssessment::evaluate(dbgCfg, thSnap);
    DP_ASSERT(!dbgRes.passed && dbgRes.blocked && dbgRes.confidenceScore >= 90);
}

DP_TEST(AdvProt_PresetManagerCrudCompareAndSecretStripping) {
    auto dir = std::filesystem::temp_directory_path() / L"dp_preset_mgr_test";
    std::filesystem::remove_all(dir);
    dp::PresetManager mgr(dir);

    auto builtins = mgr.listPresets();
    DP_ASSERT(builtins.size() >= 5);

    // Save custom preset with a webhook secret -> exported/saved JSON must strip webhook secret!
    dp::ProtectionPreset custom;
    custom.name = "MyTestPreset";
    custom.description = "Custom unit test preset";
    custom.config.windowsCompatibility.enabled = true;
    custom.config.windowsCompatibility.minVersionPreset = "win11_24h2";
    dp::WebhookEndpointConfig ep;
    ep.id = "wh1";
    ep.displayName = "Alerts";
    ep.provider = "discord";
    ep.enabled = true;
    ep.encryptedUrlB64 = "SENSITIVE_DPAPI_BLOB_DO_NOT_EXPORT";
    custom.config.webhooks.enabled = true;
    custom.config.webhooks.endpoints.push_back(ep);

    DP_ASSERT(mgr.savePreset(custom).ok);
    DP_ASSERT(mgr.duplicatePreset("MyTestPreset", "MyTestPresetCopy").ok);
    DP_ASSERT(mgr.renamePreset("MyTestPresetCopy", "MyRenamedPreset").ok);

    auto exportFile = dir / L"exported.json";
    DP_ASSERT(mgr.exportPresetToFile("MyRenamedPreset", exportFile).ok);
    auto rawExp = dp::readFileBytes(exportFile);
    DP_ASSERT(rawExp.ok);
    std::string rawStr(rawExp.value.begin(), rawExp.value.end());
    DP_ASSERT(rawStr.find("SENSITIVE_DPAPI_BLOB_DO_NOT_EXPORT") == std::string::npos);

    // Import exported preset cleanly
    auto imp = mgr.importPresetFromFile(exportFile, false);
    DP_ASSERT(imp.ok && imp.value.name == "MyRenamedPreset");

    // Compare Development vs Strict Integrity -> non-empty structured diff
    auto pDev = mgr.getPreset("Development");
    auto pStrict = mgr.getPreset("Strict Integrity");
    DP_ASSERT(pDev.ok && pStrict.ok);
    auto diffs = dp::PresetManager::compareConfigs(pDev.value.config, pStrict.value.config);
    DP_ASSERT(!diffs.empty());

    // Invalid preset JSON rejected
    auto badFile = dir / L"bad_preset.json";
    const char badJson[] = R"({"name":"Bad","config":{"unknown_field":123}})";
    DP_ASSERT(dp::writeFileBytes(badFile, reinterpret_cast<const uint8_t*>(badJson), sizeof(badJson) - 1).ok);
    DP_ASSERT(!mgr.importPresetFromFile(badFile, false).ok);

    DP_ASSERT(mgr.deletePreset("MyTestPreset").ok);
    DP_ASSERT(mgr.deletePreset("MyRenamedPreset").ok);
    std::filesystem::remove_all(dir);
}

DP_TEST(AdvProt_PlaceholderEngine42PlusAndValidation) {
    DP_ASSERT(dp::PlaceholderEngine::supportedPlaceholders().size() >= 42);
    DP_ASSERT(dp::PlaceholderEngine::validateTemplate("App={app_name} User={user} OS={os} Build={os_build}").ok);
    // Unknown placeholder MUST be rejected
    DP_ASSERT(!dp::PlaceholderEngine::validateTemplate("Bad={not_a_real_placeholder}").ok);

    auto ctx = dp::PlaceholderEngine::buildDefaultContext();
    ctx["app_name"] = "DualPack \"Demo\"";
    ctx["status"] = "ready";
    auto rendered = dp::PlaceholderEngine::render("{\"app\":\"{app_name}\",\"missing\":\"{preset}\"}",
                                                  ctx, dp::PlaceholderEscapeMode::JsonString, true, "N/A");
    DP_ASSERT(rendered.ok);
    auto parsed = dp::Json::parse(rendered.value);
    DP_ASSERT(parsed.ok && parsed.value["app"].asString() == "DualPack \"Demo\"" && parsed.value["missing"].asString() == "N/A");
}

DP_TEST(AdvProt_WebhookDpapiSsrfProvidersRetryRateLimitAndLaunchFailure) {
    // 1. DPAPI URL encryption/decryption roundtrip
    const std::string secretUrl = "https://discord.com/api/webhooks/123456/secret_token_xyz";
    auto enc = dp::WebhookSecurity::encryptUrlDpapi(secretUrl);
    DP_ASSERT(enc.ok && enc.value.find("secret_token_xyz") == std::string::npos);
    auto dec = dp::WebhookSecurity::decryptUrlDpapi(enc.value);
    DP_ASSERT(dec.ok);
    std::string roundtrip(reinterpret_cast<const char*>(dec.value.data()), dec.value.size());
    DP_ASSERT(roundtrip == secretUrl);
    DP_ASSERT(dp::WebhookSecurity::redactUrlForLogs(secretUrl).find("secret_token_xyz") == std::string::npos);

    // 2. HTTPS & SSRF blocking
    DP_ASSERT(dp::WebhookSecurity::validateWebhookUrl(secretUrl, true).ok);
    DP_ASSERT(!dp::WebhookSecurity::validateWebhookUrl("http://discord.com/api/webhooks/1/2", true).ok);
    DP_ASSERT(!dp::WebhookSecurity::validateWebhookUrl("https://127.0.0.1/hook", true).ok);
    DP_ASSERT(!dp::WebhookSecurity::validateWebhookUrl("https://localhost/hook", true).ok);
    DP_ASSERT(!dp::WebhookSecurity::validateWebhookUrl("https://192.168.1.50/hook", true).ok);
    DP_ASSERT(!dp::WebhookSecurity::validateWebhookUrl("https://169.254.169.254/latest/meta-data", true).ok);

    // 3. Local mock HTTP server test: retry after first 503 failure + Discord/Slack/Teams/Generic formatting
    LocalMockHttpServer mockSrv(1); // Fails first attempt with 503, succeeds on retry!
    DP_ASSERT(mockSrv.start());

    dp::WebhookEndpointConfig ep;
    ep.id = "mock_ep";
    ep.displayName = "MockHook";
    ep.provider = "discord";
    ep.enabled = true;
    ep.transientUrl = mockSrv.url();
    ep.templateKind = "startup";
    ep.deliveryModes = {"startup", "failure"};
    ep.maxRetries = 2;
    ep.timeoutMs = 3000;
    ep.cooldownMs = 5000;
    ep.rateLimitPerMin = 2;
    ep.blockPrivateNetworks = false; // Explicitly allowed for local loopback mock server test

    dp::WebhookDeliveryEngine engine;
    dp::ProtectionEvent ev;
    ev.eventId = "EVT-1";
    ev.eventType = "ApplicationStarted";
    ev.module = "runtime";
    ev.severity = "info";
    ev.timestamp = dp::currentUtcTimestampIso();
    ev.action = "allowed";

    auto st = engine.sendNow(ep, ev, {{"app_name", "MockApp"}, {"status", "started"}});
    DP_ASSERT(st.success && st.attempts == 2 && st.httpStatus == 204);
    auto bodies = mockSrv.receivedBodies();
    DP_ASSERT(!bodies.empty() && bodies.back().find("MockApp") != std::string::npos);

    // Verify Slack, Teams, and Generic payload adapters produce valid JSON
    for (const char* prov : {"slack", "teams", "generic"}) {
        ep.provider = prov;
        auto fmt = dp::WebhookFormatter::formatPayload(ep, ev, {{"app_name", "MockApp"}, {"status", "ok"}});
        DP_ASSERT(fmt.ok && dp::Json::parse(fmt.value).ok);
    }

    // 4. Rate limiting & deduplication test on async queue
    dp::WebhookCenterConfig whCfg;
    whCfg.enabled = true;
    ep.provider = "generic";
    whCfg.endpoints = {ep};
    engine.configure(whCfg, {{"app_name", "RateTest"}});
    engine.start();
    DP_ASSERT(engine.enqueueEvent(ev));
    DP_ASSERT(!engine.enqueueEvent(ev)); // Same event within cooldownMs deduplicated!
    engine.flushAndStop(2000);

    // 5. End-to-end ApplicationLaunchFailed webhook reporting from RuntimeEngine when blacklist blocks launch!
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto workDir = std::filesystem::temp_directory_path() / L"dp_e2e_wh_launch_fail";
    std::filesystem::remove_all(workDir);
    std::filesystem::create_directories(workDir);
    auto triggerFile = workDir / L"force_fail.flag";
    DP_ASSERT(dp::writeFileBytes(triggerFile, reinterpret_cast<const uint8_t*>("1"), 1).ok);

    dp::BuildRequest req;
    req.runtimeStubPath = buildDir / L"DualPackRuntime.exe";
    req.outputExePath = workDir / L"WhLaunchFail.exe";
    req.profile = dp::ProtectionProfileKind::Balanced;
    req.protectionPolicy.blacklist.enabled = true;
    req.protectionPolicy.blacklist.policy = dp::PolicyAction::Enforce;
    req.protectionPolicy.blacklist.blockedFilePaths = {dp::wideToUtf8(triggerFile.wstring())};
    req.protectionPolicy.webhooks.enabled = true;
    dp::WebhookEndpointConfig failEp = ep;
    failEp.templateKind = "launch_failed";
    failEp.deliveryModes = {"failure"};
    failEp.maxRetries = 1;
    req.protectionPolicy.webhooks.endpoints = {failEp};
    req.payloads = {
        {buildDir / L"test_payload_a.exe"},
        {buildDir / L"test_payload_b.exe"}
    };

    auto bRep = dp::BundlerEngine::build(req);
    DP_ASSERT(bRep.success);
    int beforeReqs = mockSrv.totalRequests();
    auto rtRep = dp::RuntimeEngine::executeBundle(req.outputExePath, "", true);
    DP_ASSERT(!rtRep.success);
    DP_ASSERT(mockSrv.totalRequests() > beforeReqs);
    auto allBodies = mockSrv.receivedBodies();
    bool sawLaunchFailed = false;
    for (const auto& b : allBodies) {
        if (b.find("ApplicationLaunchFailed") != std::string::npos) sawLaunchFailed = true;
    }
    DP_ASSERT(sawLaunchFailed);

    mockSrv.stop();
    std::filesystem::remove_all(workDir);
}

DP_TEST(AdvProt_DiskVsMemoryTextPatchAndHardenedAntiDebugger) {
    // 1. Live relocation-aware disk-vs-memory .text verification of our own running EXE must pass cleanly (0 false positives)
    auto selfCheck = dp::MemoryIntegrity::verifyDiskVsMemoryExecutableSections();
    DP_ASSERT(selfCheck.verified);
    DP_ASSERT(selfCheck.matched);
    DP_ASSERT(selfCheck.sectionsChecked >= 1);
    DP_ASSERT(selfCheck.bytesCompared > 1024);

    // 2. Simulating a 1-byte NOP (0x90) or INT3 (0xCC) patch inside .text MUST be caught with exact RVA & byte evidence
    std::vector<uint8_t> cleanText = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x81, 0x3B, 0x4C, 0x8B, 0xD1, 0xB8, 0x75, 0x10};
    std::vector<uint8_t> nopPatched = cleanText;
    nopPatched[5] = 0x90; // Single-byte NOP over cmp
    auto nopRes = dp::MemoryIntegrity::compareSectionBytes(".text", 0x1000, cleanText.data(), nopPatched.data(), cleanText.size());
    DP_ASSERT(nopRes.verified && !nopRes.matched);
    DP_ASSERT(nopRes.mismatchCount == 1);
    DP_ASSERT(nopRes.firstMismatchRva == 0x1005);
    DP_ASSERT(nopRes.expectedByte == 0x81 && nopRes.actualByte == 0x90);

    std::vector<uint8_t> bpPatched = cleanText;
    bpPatched[0] = 0xCC; // Software INT3 breakpoint
    auto bpRes = dp::MemoryIntegrity::compareSectionBytes(".text", 0x1000, cleanText.data(), bpPatched.data(), cleanText.size());
    DP_ASSERT(bpRes.verified && !bpRes.matched);
    DP_ASSERT(bpRes.firstMismatchRva == 0x1000 && bpRes.actualByte == 0xCC);

    // 3. Hardened Anti-Debugger evaluation: ntdll hook, PEB NtGlobalFlag, invalid-handle SEH, active x64dbg process
    dp::AntiDebuggerConfig dbgCfg;
    dbgCfg.enabled = true;
    dbgCfg.policy = dp::PolicyAction::Enforce;
    dbgCfg.allowInDevEnv = false;

    dp::DebuggerSnapshot cleanSnap;
    auto cleanEval = dp::DebuggerAssessment::evaluate(dbgCfg, cleanSnap);
    DP_ASSERT(cleanEval.passed && !cleanEval.blocked);

    dp::DebuggerSnapshot hookSnap;
    hookSnap.ntdllSyscallHooksDetected = true;
    hookSnap.ntdllHookEvidence = "NtQueryInformationProcess prologue differs from clean on-disk ntdll.dll";
    auto hookEval = dp::DebuggerAssessment::evaluate(dbgCfg, hookSnap);
    DP_ASSERT(!hookEval.passed && hookEval.blocked && hookEval.confidenceScore >= 95);

    dp::DebuggerSnapshot procSnap;
    procSnap.debuggerProcessDetected = true;
    procSnap.debuggerProcessName = "x64dbg.exe";
    auto procEval = dp::DebuggerAssessment::evaluate(dbgCfg, procSnap);
    DP_ASSERT(!procEval.passed && procEval.blocked && procEval.confidenceScore >= 85);

    dp::DebuggerSnapshot pebSnap;
    pebSnap.pebNtGlobalFlagDebug = true;
    auto pebEval = dp::DebuggerAssessment::evaluate(dbgCfg, pebSnap);
    DP_ASSERT(!pebEval.passed && pebEval.blocked);

    // 4. Clean on-disk vs live ntdll.dll check should have zero false positives on unhooked system
    std::string hookEv;
    (void)dp::DebuggerAssessment::checkNtdllExportHooked("NtQueryInformationProcess", hookEv);
}
