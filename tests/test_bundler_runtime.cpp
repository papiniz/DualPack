#include "tests/TestHarness.hpp"
#include "bundler/BundlerEngine.hpp"
#include "core/Paths.hpp"
#include "metadata/IconEditor.hpp"
#include "metadata/MetadataEditor.hpp"
#include "pe/PeAnalyzer.hpp"
#include "runtime/RuntimeEngine.hpp"
#include "security/CodeSigner.hpp"
#include "security/IntegrityVerifier.hpp"

#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>

DP_TEST(Bundler_DualExeSimultaneousMetadataIconAndSecurity) {
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto workDir = std::filesystem::temp_directory_path() / L"dp_e2e_dual_exe space";
    std::filesystem::remove_all(workDir);
    std::filesystem::create_directories(workDir);

    auto markerA = workDir / L"marker_a.txt";
    auto markerB = workDir / L"marker_b.txt";
    auto outExe = workDir / L"Bundled Output.exe";

    dp::BuildRequest req;
    req.runtimeStubPath = buildDir / L"DualPackRuntime.exe";
    req.outputExePath = outExe;
    req.profile = dp::ProtectionProfileKind::Balanced;
    req.launchMode = dp::LaunchMode::Simultaneous;
    req.compression = dp::CompressionAlgo::Balanced;
    req.restoreDefaultIcon = true;

    req.metadata.productName = "DualPack Test Product";
    req.metadata.fileDescription = "Integration Test Bundle";
    req.metadata.companyName = "DualPack QA";
    req.metadata.internalName = "TestBundle";
    req.metadata.originalFilename = "Bundled Output.exe";
    req.metadata.productVersion = "2.1.0.4";
    req.metadata.fileVersion = "2.1.0.4";
    req.metadata.copyright = "Copyright (c) 2026 QA";
    req.metadata.comments = "Verified build";

    dp::PayloadInputSpec p0, p1;
    p0.sourcePath = buildDir / L"test_payload_a.exe";
    p0.arguments = "--marker=\"" + dp::wideToUtf8(markerA.wstring()) + "\"";
    p1.sourcePath = buildDir / L"test_payload_b.exe";
    p1.arguments = "--marker=\"" + dp::wideToUtf8(markerB.wstring()) + "\"";
    req.payloads = {p0, p1};

    auto rep = dp::BundlerEngine::build(req);
    if (!rep.success || !rep.allVerificationsPassed) {
        std::string details = rep.errorMessage;
        for (const auto& vs : rep.verificationSteps) {
            if (!vs.passed) details += " | " + vs.name + ": " + vs.detail;
        }
        throw std::runtime_error("Build failed: " + details);
    }
    DP_ASSERT(rep.metadataApplied && rep.iconApplied);
    DP_ASSERT(rep.diagnostics.staticExposureClean); // Manifest filenames not exposed in plaintext

    // Verify metadata readback
    auto meta = dp::MetadataEditor::readMetadata(outExe);
    DP_ASSERT(meta.ok);
    DP_ASSERT(meta.value.productName == "DualPack Test Product");
    DP_ASSERT(meta.value.fileVersion == "2.1.0.4");
    DP_ASSERT(meta.value.companyName == "DualPack QA");

    // Verify icon readback
    auto ico = dp::IconEditor::extractIconFromExecutable(outExe);
    DP_ASSERT(ico.ok && ico.value.frames.size() >= 3);

    // Execute standalone runtime and verify both payloads ran and temp workspace cleaned
    auto rtRep = dp::RuntimeEngine::executeBundle(outExe, "", true);
    DP_ASSERT(rtRep.success && rtRep.integrityOk && rtRep.vmVerified && rtRep.cleanupCompleted);
    DP_ASSERT(std::filesystem::exists(markerA));
    DP_ASSERT(std::filesystem::exists(markerB));
    DP_ASSERT(!std::filesystem::exists(rtRep.tempWorkspace));

    // Also launch the standalone bundled EXE directly as an independent Windows child process!
    std::filesystem::remove(markerA);
    std::filesystem::remove(markerB);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + outExe.wstring() + L"\" --silent";
    DP_ASSERT(CreateProcessW(outExe.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, workDir.c_str(), &si, &pi));
    DP_ASSERT(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0);
    DWORD exitCode = 999;
    DP_ASSERT(GetExitCodeProcess(pi.hProcess, &exitCode) && exitCode == 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    DP_ASSERT(std::filesystem::exists(markerA));
    DP_ASSERT(std::filesystem::exists(markerB));

    // Tamper 1 byte inside .dpvm payload area AND verify both diagnostics and runtime reject it
    auto bytes = dp::readFileBytes(outExe);
    DP_ASSERT(bytes.ok);
    auto peOrig = dp::PeAnalyzer::analyzeBuffer(bytes.value.data(), bytes.value.size());
    DP_ASSERT(peOrig.isValidPe && !peOrig.sections.empty());
    const auto& dpvmSec = peOrig.sections.back();
    DP_ASSERT(dpvmSec.name == ".dpvm" && dpvmSec.virtualSize > 64);
    bytes.value[dpvmSec.rawOffset + dpvmSec.virtualSize - 16] ^= 0x5A;
    auto tamperedExe = workDir / L"Tampered.exe";
    DP_ASSERT(dp::writeFileBytes(tamperedExe, bytes.value.data(), bytes.value.size()).ok);
    DP_ASSERT(!dp::IntegrityVerifier::diagnoseBundle(tamperedExe).overallPassed);
    DP_ASSERT(!dp::RuntimeEngine::executeBundle(tamperedExe, "", true).success);

    std::filesystem::remove_all(workDir);
}

DP_TEST(Bundler_ExePlusDllPlugin) {
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto workDir = std::filesystem::temp_directory_path() / L"dp_e2e_dll";
    std::filesystem::remove_all(workDir);
    std::filesystem::create_directories(workDir);

    auto markerExe = workDir / L"exe_ok.txt";
    auto markerDll = workDir / L"dll_ok.txt";
    auto outExe = workDir / L"ExePlusDll.exe";

    dp::BuildRequest req;
    req.runtimeStubPath = buildDir / L"DualPackRuntime.exe";
    req.outputExePath = outExe;
    req.profile = dp::ProtectionProfileKind::Balanced;
    req.launchMode = dp::LaunchMode::SequentialAB;

    dp::PayloadInputSpec p0, p1;
    p0.sourcePath = buildDir / L"test_payload_a.exe";
    p0.arguments = "--marker=\"" + dp::wideToUtf8(markerExe.wstring()) + "\"";
    p1.sourcePath = buildDir / L"test_plugin.dll";
    p1.arguments = dp::wideToUtf8(markerDll.wstring());
    p1.dllEntryPoint = "DualPackPluginMain";
    req.payloads = {p0, p1};

    auto rep = dp::BundlerEngine::build(req);
    if (!rep.success) {
        std::string extra = rep.errorMessage;
        for (const auto& s : rep.verificationSteps) {
            if (!s.passed) extra += " | " + s.name + ": " + s.detail;
        }
        throw std::runtime_error("Signed build failed: " + extra);
    }

    auto rtRep = dp::RuntimeEngine::executeBundle(outExe, "", true);
    DP_ASSERT(rtRep.success);
    DP_ASSERT(rtRep.payloadStatuses.size() == 2);
    DP_ASSERT(rtRep.payloadStatuses[1].exitCode == 42);
    DP_ASSERT(std::filesystem::exists(markerExe));
    DP_ASSERT(std::filesystem::exists(markerDll));

    std::filesystem::remove_all(workDir);
}

DP_TEST(Bundler_ExePlusPs1AndUnicodePaths) {
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto workDir = std::filesystem::temp_directory_path() / L"dp_e2e_ps1_türkçe";
    std::filesystem::remove_all(workDir);
    std::filesystem::create_directories(workDir);

    auto ps1Path = workDir / L"örnek_betik.ps1";
    auto markerPs1 = workDir / L"ps1_ok.txt";
    auto markerExe = workDir / L"exe_ok.txt";
    {
        std::ofstream ofs(ps1Path, std::ios::binary);
        // UTF-8 BOM required for Windows PowerShell 5.1 to decode Unicode paths inside .ps1 scripts
        ofs << "\xEF\xBB\xBF"
            << "Set-Content -Path '" << dp::wideToUtf8(markerPs1.wstring()) << "' -Value 'PS1_OK' -NoNewline\r\n";
    }

    auto outExe = workDir / L"paket_çalıştır.exe";
    dp::BuildRequest req;
    req.runtimeStubPath = buildDir / L"DualPackRuntime.exe";
    req.outputExePath = outExe;
    req.profile = dp::ProtectionProfileKind::Balanced;
    req.launchMode = dp::LaunchMode::Simultaneous;

    dp::PayloadInputSpec p0, p1;
    p0.sourcePath = buildDir / L"test_payload_a.exe";
    p0.arguments = "--marker=\"" + dp::wideToUtf8(markerExe.wstring()) + "\"";
    p1.sourcePath = ps1Path;
    req.payloads = {p0, p1};

    auto rep = dp::BundlerEngine::build(req);
    if (!rep.success) {
        std::string extra = rep.errorMessage;
        for (const auto& s : rep.verificationSteps) {
            if (!s.passed) extra += " | " + s.name + ": " + s.detail;
        }
        throw std::runtime_error("Signed build failed: " + extra);
    }

    auto rtRep = dp::RuntimeEngine::executeBundle(outExe, "", true);
    DP_ASSERT(rtRep.success);
    DP_ASSERT(std::filesystem::exists(markerExe));
    DP_ASSERT(std::filesystem::exists(markerPs1));

    std::filesystem::remove_all(workDir);
}

DP_TEST(Bundler_CancelledBuildCleansUp) {
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto workDir = std::filesystem::temp_directory_path() / L"dp_e2e_cancel";
    std::filesystem::create_directories(workDir);
    auto outExe = workDir / L"Cancelled.exe";

    dp::BuildRequest req;
    req.runtimeStubPath = buildDir / L"DualPackRuntime.exe";
    req.outputExePath = outExe;
    req.payloads = {
        {buildDir / L"test_payload_a.exe"},
        {buildDir / L"test_payload_b.exe"}
    };

    std::atomic<bool> cancelFlag{true};
    auto rep = dp::BundlerEngine::build(req, &cancelFlag);
    DP_ASSERT(!rep.success && rep.cancelled);
    DP_ASSERT(!std::filesystem::exists(outExe));

    std::filesystem::remove_all(workDir);
}

DP_TEST(Bundler_UnicodeMetadataUacManifestIconAndProfiles) {
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto workDir = std::filesystem::temp_directory_path() / L"dp_e2e_update001";
    std::filesystem::remove_all(workDir);
    std::filesystem::create_directories(workDir);

    auto outBalanced = workDir / L"Balanced_Unicode.exe";
    dp::BuildRequest req;
    req.runtimeStubPath = buildDir / L"DualPackRuntime.exe";
    req.outputExePath = outBalanced;
    req.profile = dp::ProtectionProfileKind::Balanced;
    req.executionLevel = dp::ExecutionLevel::RequireAdministrator;
    req.launchMode = dp::LaunchMode::Simultaneous;
    req.metadata.productName = "DualPack Türkçe Ürün ŞĞÜİÖÇ";
    req.metadata.fileDescription = "Açıklama Özelliği";
    req.metadata.companyName = "Şirket A.Ş.";
    req.metadata.internalName = "IcAd";
    req.metadata.originalFilename = "Balanced_Unicode.exe";
    req.metadata.productVersion = "3.2.1.45";
    req.metadata.fileVersion = "3.2.1.45";
    req.metadata.copyright = "Telif © 2026";
    req.metadata.legalTrademarks = "TM";
    req.metadata.comments = "Unicode yorum";
    req.metadata.languageId = 1055; // Turkish

    // Use extracted multi-resolution icon from notepad.exe if present, else custom default
    auto sysNotepad = std::filesystem::path(L"C:\\Windows\\System32\\notepad.exe");
    if (std::filesystem::exists(sysNotepad)) {
        auto ico = dp::IconEditor::extractIconFromExecutable(sysNotepad);
        if (ico.ok) req.extractedIconBytes = ico.value.rawIcoBytes;
    } else {
        req.restoreDefaultIcon = true;
    }

    auto markerA = workDir / L"mon_a.txt";
    auto markerB = workDir / L"mon_b.txt";
    req.payloads = {
        {buildDir / L"test_payload_a.exe", "", "", "", "--marker=\"" + dp::wideToUtf8(markerA.wstring()) + "\""},
        {buildDir / L"test_payload_b.exe", "", "", "", "--marker=\"" + dp::wideToUtf8(markerB.wstring()) + "\""}
    };

    auto rep = dp::BundlerEngine::build(req);
    DP_ASSERT(rep.success && rep.allVerificationsPassed);
    DP_ASSERT(rep.diagnostics.peReport.resourceDirectoryValid);
    DP_ASSERT(rep.diagnostics.peReport.hasVersionResource);
    DP_ASSERT(rep.diagnostics.peReport.hasIconResource);
    DP_ASSERT(rep.diagnostics.peReport.hasManifestResource);
    DP_ASSERT(rep.diagnostics.peReport.manifestExecutionLevel == "requireAdministrator");
    DP_ASSERT(rep.diagnostics.noncesUnique);
    DP_ASSERT(!rep.diagnostics.anomalyChecks.empty());

    // Verify ALL 10 metadata fields + languageId read back via Windows VERSIONINFO API
    auto rb = dp::MetadataEditor::readMetadata(outBalanced);
    DP_ASSERT(rb.ok);
    std::string mismatch;
    DP_ASSERT(dp::MetadataEditor::verifyMetadataEquals(req.metadata, rb.value, mismatch));

    // Verify Balanced profile featureStatuses accurately report applied_verified / disabled
    bool sawVmVerified = false, sawSigDisabled = false, sawEncManifest = false;
    for (const auto& fs : rep.featureStatuses) {
        if (fs.flagBit == dp::ProtCustomVm) sawVmVerified = (fs.verificationStatus == "applied_verified");
        if (fs.flagBit == dp::ProtSignatureVerify) sawSigDisabled = (!fs.enabled && fs.verificationStatus == "disabled");
        if (fs.flagBit == dp::ProtEncryptManifest) sawEncManifest = (fs.verificationStatus == "applied_verified");
    }
    DP_ASSERT(sawVmVerified && sawSigDisabled && sawEncManifest);

    // Verify Advanced profile without requireSignedOutputCheck sets ProtSignatureVerify to audit_warning
    // AND executes cleanly at runtime without bricking unsigned builds
    req.outputExePath = workDir / L"Advanced_Audit.exe";
    req.profile = dp::ProtectionProfileKind::Advanced;
    req.executionLevel = dp::ExecutionLevel::AsInvoker;
    req.requireSignedOutputCheck = false;
    auto repAdv = dp::BundlerEngine::build(req);
    DP_ASSERT(repAdv.success);
    DP_ASSERT(repAdv.diagnostics.peReport.manifestExecutionLevel == "asInvoker");
    bool sawAuditWarn = false;
    for (const auto& fs : repAdv.featureStatuses) {
        if (fs.flagBit == dp::ProtSignatureVerify) sawAuditWarn = (fs.verificationStatus == "audit_warning");
    }
    DP_ASSERT(sawAuditWarn);
    auto advExec = dp::RuntimeEngine::executeBundle(workDir / L"Advanced_Audit.exe", "", true);
    DP_ASSERT(advExec.success && advExec.cleanupCompleted);
    DP_ASSERT(std::filesystem::exists(markerA) && std::filesystem::exists(markerB));
    std::filesystem::remove(markerA);
    std::filesystem::remove(markerB);

    // Verify Advanced profile WITH requireSignedOutputCheck fails honestly on unsigned output
    req.outputExePath = workDir / L"Advanced_Strict.exe";
    req.requireSignedOutputCheck = true;
    auto repStrict = dp::BundlerEngine::build(req);
    DP_ASSERT(!repStrict.success && !repStrict.allVerificationsPassed);

    // Verify monitored execution callback tracks PIDs, states, exit codes, and cleanup
    std::vector<std::string> seenStates;
    auto monRep = dp::RuntimeEngine::executeBundle(
        outBalanced,
        "",
        true,
        [&](const std::vector<dp::PayloadExecStatus>& sts) {
            for (const auto& s : sts) seenStates.push_back(s.state);
        });
    DP_ASSERT(monRep.success && monRep.cleanupCompleted);
    DP_ASSERT(monRep.payloadStatuses.size() == 2);
    DP_ASSERT(monRep.payloadStatuses[0].pid != 0 && monRep.payloadStatuses[1].pid != 0);
    DP_ASSERT(monRep.payloadStatuses[0].exitCode == 0 && monRep.payloadStatuses[1].exitCode == 0);
    DP_ASSERT(!seenStates.empty());
    DP_ASSERT(!std::filesystem::exists(monRep.tempWorkspace));

    std::filesystem::remove_all(workDir);
}

DP_TEST(Security_CodeSignerPfxAndSectionHashBinding) {
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto workDir = std::filesystem::temp_directory_path() / L"dp_e2e_sign_bind";
    std::filesystem::remove_all(workDir);
    std::filesystem::create_directories(workDir);

    auto pfxPath = workDir / L"dev_test.pfx";
    DP_ASSERT(dp::CodeSigner::createSelfSignedPfx(pfxPath, "CN=DualPack Test Signer", "TestPass123!").ok);

    auto outExe = workDir / L"SignedBundle.exe";
    dp::BuildRequest req;
    req.runtimeStubPath = buildDir / L"DualPackRuntime.exe";
    req.outputExePath = outExe;
    req.profile = dp::ProtectionProfileKind::Balanced;
    req.signing.mode = dp::SigningMode::PfxFile;
    req.signing.pfxPath = pfxPath;
    req.signing.pfxPassword = "TestPass123!";
    req.payloads = {
        {buildDir / L"test_payload_a.exe"},
        {buildDir / L"test_payload_b.exe"}
    };

    auto rep = dp::BundlerEngine::build(req);
    if (!rep.success) {
        std::string extra = rep.errorMessage;
        for (const auto& s : rep.verificationSteps) {
            if (!s.passed) extra += " | " + s.name + ": " + s.detail;
        }
        throw std::runtime_error("Signed build failed: " + extra);
    }
    DP_ASSERT(rep.diagnostics.signature.isSigned);
    DP_ASSERT(rep.diagnostics.signature.status != "unsigned");
    DP_ASSERT(rep.diagnostics.signature.status != "invalid_hash");

    // Flip 1 byte in .dpvm -> Authenticode digest must detect invalid_hash
    auto bytes = dp::readFileBytes(outExe);
    DP_ASSERT(bytes.ok);
    auto pe = dp::PeAnalyzer::analyzeBuffer(bytes.value.data(), bytes.value.size());
    for (const auto& s : pe.sections) {
        if (s.name == ".dpvm") {
            bytes.value[s.rawOffset + 8] ^= 0xFF;
        }
    }
    auto tamperedSigned = workDir / L"SignedTampered.exe";
    DP_ASSERT(dp::writeFileBytes(tamperedSigned, bytes.value.data(), bytes.value.size()).ok);
    auto badSig = dp::IntegrityVerifier::verifyAuthenticode(tamperedSigned);
    if (!badSig.isSigned || badSig.isValid) {
        throw std::runtime_error("Unexpected badSig: signed=" + std::to_string(badSig.isSigned) +
                                 " valid=" + std::to_string(badSig.isValid) +
                                 " status=" + badSig.status + " detail=" + badSig.detail);
    }
    DP_ASSERT(badSig.status == "invalid_hash" || badSig.status == "untrusted_root");
    DP_ASSERT(!dp::IntegrityVerifier::diagnoseBundle(tamperedSigned).overallPassed);

    // Verify .text/.rsrc hash binding inside DPVM and ProtRuntimeIntegrity even if PE CheckSum is recalculated
    req.signing.mode = dp::SigningMode::None;
    req.profile = dp::ProtectionProfileKind::Custom;
    req.protectionFlags = dp::ProtPayloadEncryption | dp::ProtPerBuildKey | dp::ProtManifestIntegrity |
                          dp::ProtRuntimeIntegrity | dp::ProtAutomaticCleanup;
    req.outputExePath = workDir / L"BoundNoVmBundle.exe";
    auto noVmRep = dp::BundlerEngine::build(req);
    DP_ASSERT(noVmRep.success);
    auto noVmBytes = dp::readFileBytes(req.outputExePath);
    DP_ASSERT(noVmBytes.ok);
    auto noVmPe = dp::PeAnalyzer::analyzeBuffer(noVmBytes.value.data(), noVmBytes.value.size());
    for (const auto& s : noVmPe.sections) {
        if (s.name == ".rsrc" && s.rawSize > 64) {
            noVmBytes.value[s.rawOffset + 32] ^= 0x5A;
            break;
        }
    }
    IMAGE_DOS_HEADER noVmDos{};
    std::memcpy(&noVmDos, noVmBytes.value.data(), sizeof(noVmDos));
    size_t noVmCsOff = static_cast<size_t>(noVmDos.e_lfanew) + 4 + sizeof(IMAGE_FILE_HEADER) + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
    uint32_t noVmNewCs = dp::PeAnalyzer::computePeCheckSum(noVmBytes.value.data(), noVmBytes.value.size(), noVmCsOff);
    std::memcpy(noVmBytes.value.data() + noVmCsOff, &noVmNewCs, sizeof(noVmNewCs));
    auto noVmPatched = workDir / L"RsrcPatchedNoVm.exe";
    DP_ASSERT(dp::writeFileBytes(noVmPatched, noVmBytes.value.data(), noVmBytes.value.size()).ok);
    DP_ASSERT(!dp::IntegrityVerifier::diagnoseBundle(noVmPatched).overallPassed);
    DP_ASSERT(!dp::RuntimeEngine::executeBundle(noVmPatched, "", true).success);

    // Verify .text/.rsrc hash binding inside DPVM even if PE CheckSum is recalculated after patching .text
    req.profile = dp::ProtectionProfileKind::Balanced;
    req.outputExePath = workDir / L"BoundBundle.exe";
    auto boundRep = dp::BundlerEngine::build(req);
    DP_ASSERT(boundRep.success);
    auto boundBytes = dp::readFileBytes(req.outputExePath);
    DP_ASSERT(boundBytes.ok);
    auto boundPe = dp::PeAnalyzer::analyzeBuffer(boundBytes.value.data(), boundBytes.value.size());
    for (const auto& s : boundPe.sections) {
        if (s.name == ".text" && s.rawSize > 64) {
            boundBytes.value[s.rawOffset + 32] ^= 0x33;
            break;
        }
    }
    // Recompute PE CheckSum at OptionalHeader64.CheckSum
    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, boundBytes.value.data(), sizeof(dos));
    size_t csOff = static_cast<size_t>(dos.e_lfanew) + 4 + sizeof(IMAGE_FILE_HEADER) + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
    uint32_t newCs = dp::PeAnalyzer::computePeCheckSum(boundBytes.value.data(), boundBytes.value.size(), csOff);
    std::memcpy(boundBytes.value.data() + csOff, &newCs, sizeof(newCs));
    auto patchedExe = workDir / L"RsrcPatchedValidCsum.exe";
    DP_ASSERT(dp::writeFileBytes(patchedExe, boundBytes.value.data(), boundBytes.value.size()).ok);
    DP_ASSERT(!dp::IntegrityVerifier::diagnoseBundle(patchedExe).overallPassed);
    DP_ASSERT(!dp::RuntimeEngine::executeBundle(patchedExe, "", true).success);

    std::filesystem::remove_all(workDir);
}

DP_TEST(Bundler_DpprojCliWorkingDirEnvVarsAndCompanion) {
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto workDir = std::filesystem::temp_directory_path() / L"dp_e2e_cli_companion";
    std::filesystem::remove_all(workDir);
    std::filesystem::create_directories(workDir);

    auto companionPath = workDir / L"companion_cfg.json";
    {
        std::ofstream ofs(companionPath, std::ios::binary);
        ofs << "{\"cfg\":\"COMPANION_OK\"}";
    }

    auto ps1Path = workDir / L"check_env.ps1";
    auto outReport = workDir / L"env_result.txt";
    {
        std::ofstream ofs(ps1Path, std::ios::binary);
        ofs << "\xEF\xBB\xBF"
            << "$cfg = Get-Content -Raw -Path 'companion_cfg.json'\r\n"
            << "$line = $env:DUALPACK_CUSTOM_VAR + '|' + $env:DUALPACK_EXE_DIR + '|' + (Get-Location).Path + '|' + $cfg\r\n"
            << "Set-Content -Path '" << dp::wideToUtf8(outReport.wstring()) << "' -Value $line -NoNewline\r\n";
    }

    auto markerA = workDir / L"cli_a.txt";
    auto outExe = workDir / L"CliBundle.exe";
    auto projPath = workDir / L"test.dpproj";

    dp::BuildRequest req;
    req.outputExePath = outExe;
    req.profile = dp::ProtectionProfileKind::Balanced;
    req.launchMode = dp::LaunchMode::Simultaneous;
    req.workingDirMode = dp::WorkingDirMode::BundleExeDirectory;
    req.singleInstance = true;
    req.customEnvVars["DUALPACK_CUSTOM_VAR"] = "ENV_VAL_99";
    req.payloads = {
        {buildDir / L"test_payload_a.exe", "", "", "", "--marker=\"" + dp::wideToUtf8(markerA.wstring()) + "\""},
        {ps1Path}
    };
    dp::PayloadInputSpec comp;
    comp.sourcePath = companionPath;
    comp.extractOnly = true;
    req.payloads.push_back(comp);

    // Move companion source outside workDir so BundleExeDirectory test verifies real extraction!
    auto compSource = workDir / L"src_assets" / L"companion_cfg.json";
    std::filesystem::create_directories(compSource.parent_path());
    std::filesystem::rename(companionPath, compSource);
    req.payloads[2].sourcePath = compSource;

    std::string projJson = req.toProjectJson().dump(2);
    DP_ASSERT(dp::writeFileBytes(projPath, reinterpret_cast<const uint8_t*>(projJson.data()), projJson.size()).ok);

    auto cliExe = buildDir / L"DualPackCLI.exe";
    auto runCli = [&](const std::wstring& args) -> DWORD {
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi{};
        std::wstring cmd = L"\"" + cliExe.wstring() + L"\" " + args;
        DP_ASSERT(CreateProcessW(cliExe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi));
        DP_ASSERT(WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0);
        DWORD rc = 999;
        GetExitCodeProcess(pi.hProcess, &rc);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return rc;
    };

    DP_ASSERT(runCli(L"build \"" + projPath.wstring() + L"\"") == 0);
    DP_ASSERT(std::filesystem::exists(outExe));
    DP_ASSERT(runCli(L"verify \"" + outExe.wstring() + L"\"") == 0);

    auto rt = dp::RuntimeEngine::executeBundle(outExe, "", true);
    DP_ASSERT(rt.success && rt.cleanupCompleted);
    DP_ASSERT(std::filesystem::exists(markerA));
    DP_ASSERT(std::filesystem::exists(outReport));
    // Companion extracted into BundleExeDirectory during run should be cleaned up on exit
    DP_ASSERT(!std::filesystem::exists(workDir / L"companion_cfg.json"));

    auto resBytes = dp::readFileBytes(outReport);
    DP_ASSERT(resBytes.ok);
    std::string resStr(resBytes.value.begin(), resBytes.value.end());
    DP_ASSERT(resStr.find("ENV_VAL_99") != std::string::npos);
    DP_ASSERT(resStr.find("COMPANION_OK") != std::string::npos);

    std::filesystem::remove_all(workDir);
}

DP_TEST(Runtime_RandomizedStagingNamesAndLocations) {
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto workDir = std::filesystem::temp_directory_path() / L"dp_e2e_rand_staging";
    std::filesystem::remove_all(workDir);
    std::filesystem::create_directories(workDir);

    auto markerA = workDir / L"rand_a.txt";
    auto markerB = workDir / L"rand_b.txt";
    auto outExe = workDir / L"RandBundle.exe";

    dp::BuildRequest req;
    req.runtimeStubPath = buildDir / L"DualPackRuntime.exe";
    req.outputExePath = outExe;
    req.profile = dp::ProtectionProfileKind::Balanced;
    req.randomizeStagingPaths = true;
    req.payloads = {
        {buildDir / L"test_payload_a.exe", "", "", "", "--marker=\"" + dp::wideToUtf8(markerA.wstring()) + "\""},
        {buildDir / L"test_payload_b.exe", "", "", "", "--marker=\"" + dp::wideToUtf8(markerB.wstring()) + "\""}
    };

    auto rep = dp::BundlerEngine::build(req);
    DP_ASSERT(rep.success);

    auto isUuidFolder = [](const std::string& name) {
        return name.size() == 36 && name[8] == '-' && name[13] == '-' && name[18] == '-' && name[23] == '-';
    };

    auto rt1 = dp::RuntimeEngine::executeBundle(outExe, "", true);
    DP_ASSERT(rt1.success && rt1.cleanupCompleted);
    DP_ASSERT(!std::filesystem::exists(rt1.tempWorkspace));
    DP_ASSERT(std::filesystem::exists(markerA) && std::filesystem::exists(markerB));
    std::string ws1 = dp::wideToUtf8(rt1.tempWorkspace.wstring());
    DP_ASSERT(ws1.find("DualPack") == std::string::npos && ws1.find("sessions") == std::string::npos);
    DP_ASSERT(isUuidFolder(rt1.tempWorkspace.filename().string()));

    std::filesystem::remove(markerA);
    std::filesystem::remove(markerB);

    auto rt2 = dp::RuntimeEngine::executeBundle(outExe, "", true);
    DP_ASSERT(rt2.success && rt2.cleanupCompleted);
    DP_ASSERT(!std::filesystem::exists(rt2.tempWorkspace));
    DP_ASSERT(rt1.tempWorkspace != rt2.tempWorkspace);
    DP_ASSERT(std::filesystem::exists(markerA) && std::filesystem::exists(markerB));
    std::string ws2 = dp::wideToUtf8(rt2.tempWorkspace.wstring());
    DP_ASSERT(ws2.find("DualPack") == std::string::npos && ws2.find("sessions") == std::string::npos);
    DP_ASSERT(isUuidFolder(rt2.tempWorkspace.filename().string()));

    std::filesystem::remove_all(workDir);
}

DP_TEST(Bundler_BatVbsRepeatedExecutionAndNoPlaintextKeys) {
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto workDir = std::filesystem::temp_directory_path() / L"dp_e2e_bat_vbs";
    std::filesystem::remove_all(workDir);
    std::filesystem::create_directories(workDir);

    auto batPath = workDir / L"secret_payload_bat_name.bat";
    auto vbsPath = workDir / L"secret_payload_vbs_name.vbs";
    auto markerBat = workDir / L"bat_ok.txt";
    auto markerVbs = workDir / L"vbs_ok.txt";

    {
        std::ofstream ofs(batPath, std::ios::binary);
        ofs << "@echo off\r\necho BAT_OK> \"" << dp::wideToUtf8(markerBat.wstring()) << "\"\r\n";
    }
    {
        std::ofstream ofs(vbsPath, std::ios::binary);
        ofs << "Set fso = CreateObject(\"Scripting.FileSystemObject\")\r\n"
            << "Set f = fso.CreateTextFile(\"" << dp::wideToUtf8(markerVbs.wstring()) << "\", True)\r\n"
            << "f.WriteLine \"VBS_OK\"\r\n"
            << "f.Close\r\n";
    }

    auto outExe = workDir / L"BatPlusVbs.exe";
    dp::BuildRequest req;
    req.runtimeStubPath = buildDir / L"DualPackRuntime.exe";
    req.outputExePath = outExe;
    req.profile = dp::ProtectionProfileKind::Balanced;
    req.launchMode = dp::LaunchMode::Simultaneous;
    req.payloads = {{batPath}, {vbsPath}};

    auto rep = dp::BundlerEngine::build(req);
    DP_ASSERT(rep.success && rep.allVerificationsPassed);
    DP_ASSERT(rep.diagnostics.staticExposureClean);

    // Ensure neither original script filename nor plaintext script body appears inside output EXE
    auto exeBytes = dp::readFileBytes(outExe);
    DP_ASSERT(exeBytes.ok);
    const std::string markerLiteral = "Scripting.FileSystemObject";
    auto found = std::search(exeBytes.value.begin(), exeBytes.value.end(), markerLiteral.begin(), markerLiteral.end());
    DP_ASSERT(found == exeBytes.value.end());

    // Execute twice consecutively (repeated execution + cleanup test)
    for (int run = 0; run < 2; ++run) {
        std::filesystem::remove(markerBat);
        std::filesystem::remove(markerVbs);
        auto rt = dp::RuntimeEngine::executeBundle(outExe, "", true);
        DP_ASSERT(rt.success && rt.cleanupCompleted);
        DP_ASSERT(std::filesystem::exists(markerBat));
        DP_ASSERT(std::filesystem::exists(markerVbs));
        DP_ASSERT(!std::filesystem::exists(rt.tempWorkspace));
    }

    std::filesystem::remove_all(workDir);
}
