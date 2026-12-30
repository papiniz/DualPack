#include "tests/TestHarness.hpp"
#include "bundler/BundlerEngine.hpp"
#include "core/Paths.hpp"
#include "protection/BinarySignatureDatabase.hpp"
#include "protection/BlacklistEvaluator.hpp"
#include "protection/DebuggerAssessment.hpp"
#include "protection/DriverIdentity.hpp"
#include "protection/EnvironmentAssessment.hpp"
#include "protection/IntegrityEngine.hpp"
#include "protection/PlatformSecurity.hpp"
#include "protection/ProtectionOrchestrator.hpp"
#include "runtime/RuntimeEngine.hpp"

#include <cstring>
#include <filesystem>
#include <fstream>

DP_TEST(Protection_ConfigStrictValidationAndRoundtrip) {
    dp::ProtectionConfig cfg;
    cfg.antiSandbox.enabled = true;
    cfg.antiSandbox.policy = dp::PolicyAction::Enforce;
    cfg.antiSandbox.minConfidenceToBlock = 75;
    cfg.platformRequirements.hvci = {true, true};
    cfg.platformRequirements.tpm20 = {true, true};
    cfg.platformRequirements.ftpm = {true, false};
    cfg.platformRequirements.secureBoot = {true, false};
    cfg.blacklist.enabled = true;
    cfg.blacklist.matchMode = "all";
    cfg.blacklist.blockedUsernames = {"analyst"};
    cfg.blacklist.blockedFilePaths = {"C:\\sandbox\\marker.txt"};

    auto j = cfg.toJson();
    auto parsed = dp::ProtectionConfig::fromJsonStrict(j);
    DP_ASSERT(parsed.ok);
    DP_ASSERT(parsed.value.antiSandbox.minConfidenceToBlock == 75);
    DP_ASSERT(parsed.value.platformRequirements.hvci.required);
    DP_ASSERT(!parsed.value.platformRequirements.ftpm.required);
    DP_ASSERT(parsed.value.blacklist.matchMode == "all");
    DP_ASSERT(parsed.value.blacklist.blockedUsernames.size() == 1);

    // Unknown key must be rejected (never silently accepted)
    auto badUnknown = dp::Json::parse(R"({"unknown_module": {"enabled": true}})");
    DP_ASSERT(badUnknown.ok);
    DP_ASSERT(!dp::ProtectionConfig::fromJsonStrict(badUnknown.value).ok);

    // Contradictory platform requirement (required=true while enabled=false) must be rejected
    auto badPlat = dp::Json::parse(R"({"platform_requirements": {"hvci": {"enabled": false, "required": true}}})");
    DP_ASSERT(badPlat.ok);
    DP_ASSERT(!dp::ProtectionConfig::fromJsonStrict(badPlat.value).ok);

    // Invalid policy name must be rejected
    auto badPolicy = dp::Json::parse(R"({"anti_debugger": {"enabled": true, "policy": "kill_everything"}})");
    DP_ASSERT(badPolicy.ok);
    DP_ASSERT(!dp::ProtectionConfig::fromJsonStrict(badPolicy.value).ok);
}

DP_TEST(Protection_AntiSandboxEnvironmentsAndFalsePositiveReduction) {
    dp::AntiSandboxConfig cfg;
    cfg.enabled = true;
    cfg.policy = dp::PolicyAction::Enforce;
    cfg.minConfidenceToBlock = 70;

    // 1. Normal Windows 11 desktop with Hyper-V / VBS active -> MUST NOT false-positive!
    dp::EnvironmentSnapshot normalWin11;
    normalWin11.logicalCores = 16;
    normalWin11.totalRamMb = 32768;
    normalWin11.systemDiskGb = 1000;
    normalWin11.uptimeSeconds = 7200;
    normalWin11.screenWidth = 2560;
    normalWin11.screenHeight = 1440;
    normalWin11.hypervisorPresentBit = true;
    normalWin11.hypervisorVendor = "Microsoft Hv";
    normalWin11.biosVendor = "American Megatrends";
    normalWin11.systemManufacturer = "ASUS";
    normalWin11.systemProductName = "ROG STRIX";
    normalWin11.currentUsername = "bilgi";
    auto rNormal = dp::EnvironmentAssessment::evaluate(cfg, normalWin11);
    DP_ASSERT(rNormal.passed && !rNormal.blocked);

    // 2. Windows Sandbox -> blocked
    dp::EnvironmentSnapshot winSandbox = normalWin11;
    winSandbox.currentUsername = "WDAGUtilityAccount";
    winSandbox.systemProductName = "Virtual Machine";
    auto rSandbox = dp::EnvironmentAssessment::evaluate(cfg, winSandbox);
    DP_ASSERT(!rSandbox.passed && rSandbox.blocked);

    // 3. VirtualBox -> blocked
    dp::EnvironmentSnapshot vbox = normalWin11;
    vbox.hypervisorVendor = "VBoxVBoxVBox";
    vbox.systemManufacturer = "innotek GmbH";
    vbox.systemProductName = "VirtualBox";
    vbox.detectedVmDevices = {"\\\\.\\VBoxGuest"};
    auto rVbox = dp::EnvironmentAssessment::evaluate(cfg, vbox);
    DP_ASSERT(!rVbox.passed && rVbox.blocked);

    // 4. VMware -> blocked
    dp::EnvironmentSnapshot vmware = normalWin11;
    vmware.hypervisorVendor = "VMwareVMware";
    vmware.biosVendor = "Phoenix Technologies LTD";
    vmware.systemManufacturer = "VMware, Inc.";
    vmware.systemProductName = "VMware Virtual Platform";
    auto rVmware = dp::EnvironmentAssessment::evaluate(cfg, vmware);
    DP_ASSERT(!rVmware.passed && rVmware.blocked);

    // 5. Single weak signal alone (fresh boot uptime < 60s) -> MUST NOT block!
    dp::EnvironmentSnapshot freshBoot = normalWin11;
    freshBoot.uptimeSeconds = 15;
    auto rFresh = dp::EnvironmentAssessment::evaluate(cfg, freshBoot);
    DP_ASSERT(rFresh.passed && !rFresh.blocked);
}

DP_TEST(Protection_AntiDebuggerPoliciesAndDevOverride) {
    dp::AntiDebuggerConfig cfg;
    cfg.enabled = true;
    cfg.policy = dp::PolicyAction::Enforce;
    cfg.allowInDevEnv = true;

    // Clean environment
    dp::DebuggerSnapshot clean{};
    auto rClean = dp::DebuggerAssessment::evaluate(cfg, clean);
    DP_ASSERT(rClean.passed && !rClean.blocked);

    // Debugger attached without dev override -> blocked gracefully
    dp::DebuggerSnapshot attached{};
    attached.isDebuggerPresentApi = true;
    auto rBlock = dp::DebuggerAssessment::evaluate(cfg, attached);
    DP_ASSERT(!rBlock.passed && rBlock.blocked);

    // Debugger attached WITH dev override -> permitted
    attached.devOverrideEnabled = true;
    auto rDev = dp::DebuggerAssessment::evaluate(cfg, attached);
    DP_ASSERT(rDev.passed && !rDev.blocked);

    // Audit mode never blocks
    cfg.policy = dp::PolicyAction::Audit;
    attached.devOverrideEnabled = false;
    auto rAudit = dp::DebuggerAssessment::evaluate(cfg, attached);
    DP_ASSERT(!rAudit.passed && !rAudit.blocked);
}

DP_TEST(Protection_PlatformSecurityMatrixAndTpmVsFtpm) {
    dp::PlatformSecuritySnapshot snap;
    snap.hvci = {"hvci", true, false, false, "not_detected", "failed", "", "disabled"};
    snap.tpm20 = {"tpm20", true, true, true, "detected", "verified", "", "dTPM FIFO"};
    snap.ftpm = {"ftpm", true, false, false, "not_detected", "unverified", "", "discrete TPM, not fTPM"};
    snap.secureBoot = {"secure_boot", true, false, false, "not_detected", "unverified", "", "disabled"};
    snap.iommu = {"iommu", true, true, true, "detected", "verified", "", "DMAR=1"};
    snap.vbs = {"vbs", true, true, true, "detected", "verified", "", "VBS=1"};
    snap.memoryIntegrity = snap.hvci;
    snap.memoryIntegrity.feature = "memory_integrity";

    // Require TPM 2.0 + IOMMU, make Secure Boot & fTPM Optional, disable HVCI -> MUST PASS!
    dp::PlatformSecurityConfig cfg;
    cfg.tpm20 = {true, true};
    cfg.iommu = {true, true};
    cfg.ftpm = {true, false};
    cfg.secureBoot = {true, false};
    cfg.hvci = {false, false};
    auto rPass = dp::PlatformSecurity::evaluate(cfg, snap);
    DP_ASSERT(rPass.passed && !rPass.blocked);

    // Requiring fTPM specifically on a discrete TPM system -> MUST BLOCK (TPM 2.0 != fTPM)!
    cfg.ftpm = {true, true};
    auto rFtpmFail = dp::PlatformSecurity::evaluate(cfg, snap);
    DP_ASSERT(!rFtpmFail.passed && rFtpmFail.blocked);

    // Requiring HVCI when disabled -> MUST BLOCK
    cfg.ftpm = {false, false};
    cfg.hvci = {true, true};
    auto rHvciFail = dp::PlatformSecurity::evaluate(cfg, snap);
    DP_ASSERT(!rHvciFail.passed && rHvciFail.blocked);

    // Live read-only collection must succeed without throwing
    auto liveSnap = dp::PlatformSecurity::collectLiveSnapshot();
    DP_ASSERT(!liveSnap.hvci.detectionStatus.empty() && !liveSnap.tpm20.detectionStatus.empty());
}

DP_TEST(Protection_VmHardenedLoaderSignatureDbAndMultiEvidence) {
    auto db = dp::BinarySignatureDatabase::loadBuiltinVerified();
    DP_ASSERT(db.entries().size() >= 8);

    // Invalid signature DB must be rejected
    auto badDb = dp::Json::parse(R"({"db_version": 99, "signatures": []})");
    DP_ASSERT(badDb.ok);
    DP_ASSERT(!dp::BinarySignatureDatabase::loadFromJson(badDb.value).ok);

    auto tempDir = std::filesystem::temp_directory_path() / L"dp_vml_sig_test";
    std::filesystem::remove_all(tempDir);
    std::filesystem::create_directories(tempDir);

    // 1. Missing driver
    auto rMissing = dp::DriverIdentity::inspectBinaryFile(tempDir / L"nonexistent.sys", db, 2);
    DP_ASSERT(rMissing.verificationStatus == "missing");

    // 2. Unknown benign binary -> "unknown"
    auto benignPath = tempDir / L"random_driver.sys";
    const char benignData[] = "Just a normal unsigned test buffer with no VmLoader markers";
    DP_ASSERT(dp::writeFileBytes(benignPath, reinterpret_cast<const uint8_t*>(benignData), sizeof(benignData)).ok);
    auto rUnknown = dp::DriverIdentity::inspectBinaryFile(benignPath, db, 2);
    DP_ASSERT(rUnknown.verificationStatus == "unknown");

    // 3. Single generic pool tag alone ('dDyV' = 56 79 44 64) -> partial_evidence, NOT confirmed!
    auto singleMarkerPath = tempDir / L"single_marker.bin";
    const uint8_t singleData[] = {0x90, 0x90, 0x56, 0x79, 0x44, 0x64, 0xC3};
    DP_ASSERT(dp::writeFileBytes(singleMarkerPath, singleData, sizeof(singleData)).ok);
    auto rPartial = dp::DriverIdentity::inspectBinaryFile(singleMarkerPath, db, 2);
    DP_ASSERT(rPartial.verificationStatus == "partial_evidence");

    // 4. Renamed binary with DIFFERENT SHA-256 containing 2+ verified VmLoader markers -> confirmed_match!
    auto renamedPath = tempDir / L"completely_renamed_xyz.bin";
    std::string multiMarker = "RANDOM_SALT_998123 VmLoader: firmware hook installation failed ... VmLoader: pnp hook installation failed";
    DP_ASSERT(dp::writeFileBytes(renamedPath, reinterpret_cast<const uint8_t*>(multiMarker.data()), multiMarker.size()).ok);
    auto rConfirmed = dp::DriverIdentity::inspectBinaryFile(renamedPath, db, 2);
    DP_ASSERT(rConfirmed.verificationStatus == "confirmed_match");
    DP_ASSERT(rConfirmed.matchedMarkerIds.size() >= 2);

    // 5. Real artifact check on VMHardenedLoader/VmLoader.pdb if present on this machine
    std::filesystem::path realPdb = L"C:\\Users\\bilgi\\Desktop\\c++protector\\VMHardenedLoader\\VmLoader.pdb";
    if (std::filesystem::exists(realPdb)) {
        auto rPdb = dp::DriverIdentity::inspectBinaryFile(realPdb, db, 2);
        DP_ASSERT(rPdb.verificationStatus == "confirmed_match");
    }

    std::filesystem::remove_all(tempDir);
}

DP_TEST(Protection_IntegrityEngineCrc32Crc64AndConfigVerification) {
    // IEEE 802.3 CRC32 KAT: "123456789" -> 0xCBF43926
    const uint8_t kat[] = "123456789";
    DP_ASSERT(dp::IntegrityEngine::computeCrc32(kat, 9) == 0xCBF43926UL);
    uint64_t c64a = dp::IntegrityEngine::computeCrc64(kat, 9);
    uint64_t c64b = dp::IntegrityEngine::computeCrc64(kat, 9);
    DP_ASSERT(c64a != 0 && c64a == c64b);

    // Valid vs Modified buffer check
    auto sha = dp::CryptoEngine::sha256(kat, 9);
    DP_ASSERT(sha.ok);
    auto okRec = dp::IntegrityEngine::verifyBuffer("T1", "kat", kat, 9, true, 0xCBF43926UL, true, c64a, true, &sha.value);
    DP_ASSERT(okRec.state == dp::IntegrityState::Valid);

    uint8_t modified[] = "123456780";
    auto modRec = dp::IntegrityEngine::verifyBuffer("T2", "kat_mod", modified, 9, true, 0xCBF43926UL, true, c64a, true, &sha.value);
    DP_ASSERT(modRec.state == dp::IntegrityState::Modified);

    // Missing file returns IntegrityState::Missing
    auto missRec = dp::IntegrityEngine::verifyFile("T3", std::filesystem::temp_directory_path() / L"dp_does_not_exist_9911.bin");
    DP_ASSERT(missRec.state == dp::IntegrityState::Missing);

    // Live memory & config integrity with valid vs tampered config SHA-256
    dp::ProtectionConfig cfg;
    std::string cfgStr = cfg.toJson().dump();
    auto cfgSha = dp::CryptoEngine::sha256(reinterpret_cast<const uint8_t*>(cfgStr.data()), cfgStr.size());
    DP_ASSERT(cfgSha.ok);
    dp::AntiDumperConfig adCfg;
    adCfg.enabled = true;
    adCfg.policy = dp::PolicyAction::Enforce;
    auto memOk = dp::IntegrityEngine::evaluateMemoryAndAntiDumper(adCfg, cfg.integrity, {}, &cfg, &cfgSha.value);
    DP_ASSERT(memOk.passed && !memOk.blocked);

    dp::Sha256Digest wrongCfgSha = cfgSha.value;
    wrongCfgSha[0] ^= 0xFF;
    auto memTampered = dp::IntegrityEngine::evaluateMemoryAndAntiDumper(adCfg, cfg.integrity, {}, &cfg, &wrongCfgSha);
    DP_ASSERT(!memTampered.passed && memTampered.blocked);
}

DP_TEST(Protection_CustomBlacklistAndRuntimeEnforcement) {
    // 1. Unit test: matchMode == "all" ("şu kullanıcı adı olduğunda şurda şu dosyalar varsa açılmasın")
    dp::BlacklistConfig bl;
    bl.enabled = true;
    bl.policy = dp::PolicyAction::Enforce;
    bl.matchMode = "all";
    bl.blockedUsernames = {"TargetUser"};
    bl.blockedFilePaths = {"C:\\Secret\\block.flag"};

    dp::BlacklistSnapshot snap;
    snap.useLiveOsLookups = false;
    snap.username = "targetuser"; // case-insensitive default
    snap.computerName = "DEV-PC";
    // Only username matches, file does NOT exist -> MUST ALLOW in "all" mode!
    auto rOnlyUser = dp::BlacklistEvaluator::evaluate(bl, snap);
    DP_ASSERT(rOnlyUser.passed && !rOnlyUser.blocked);

    // Both username AND file exist -> MUST BLOCK!
    snap.existingPaths.insert("C:\\Secret\\block.flag");
    auto rBoth = dp::BlacklistEvaluator::evaluate(bl, snap);
    DP_ASSERT(!rBoth.passed && rBoth.blocked);

    // 2. End-to-end runtime enforcement test: build a bundle whose blacklist targets a real temp file
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto workDir = std::filesystem::temp_directory_path() / L"dp_e2e_blacklist";
    std::filesystem::remove_all(workDir);
    std::filesystem::create_directories(workDir);

    auto blockTriggerFile = workDir / L"do_not_run.flag";
    auto markerA = workDir / L"bl_a.txt";
    auto markerB = workDir / L"bl_b.txt";
    auto outExe = workDir / L"BlacklistProtected.exe";

    dp::BuildRequest req;
    req.runtimeStubPath = buildDir / L"DualPackRuntime.exe";
    req.outputExePath = outExe;
    req.profile = dp::ProtectionProfileKind::Balanced;
    req.protectionPolicy.blacklist.enabled = true;
    req.protectionPolicy.blacklist.policy = dp::PolicyAction::Enforce;
    req.protectionPolicy.blacklist.matchMode = "any";
    req.protectionPolicy.blacklist.blockedFilePaths = {dp::wideToUtf8(blockTriggerFile.wstring())};
    req.payloads = {
        {buildDir / L"test_payload_a.exe", "", "", "", "--marker=\"" + dp::wideToUtf8(markerA.wstring()) + "\""},
        {buildDir / L"test_payload_b.exe", "", "", "", "--marker=\"" + dp::wideToUtf8(markerB.wstring()) + "\""}
    };

    auto rep = dp::BundlerEngine::build(req);
    DP_ASSERT(rep.success);

    // Trigger file absent -> bundle executes normally
    auto rtAllow = dp::RuntimeEngine::executeBundle(outExe, "", true);
    DP_ASSERT(rtAllow.success);
    DP_ASSERT(std::filesystem::exists(markerA) && std::filesystem::exists(markerB));
    std::filesystem::remove(markerA);
    std::filesystem::remove(markerB);

    // Create trigger file -> bundle is blocked BEFORE launching payloads!
    {
        std::ofstream ofs(blockTriggerFile, std::ios::binary);
        ofs << "BLOCK";
    }
    auto rtBlock = dp::RuntimeEngine::executeBundle(outExe, "", true);
    DP_ASSERT(!rtBlock.success);
    DP_ASSERT(rtBlock.errorMessage.find("blacklist") != std::string::npos);
    DP_ASSERT(!std::filesystem::exists(markerA) && !std::filesystem::exists(markerB));

    std::filesystem::remove_all(workDir);
}
