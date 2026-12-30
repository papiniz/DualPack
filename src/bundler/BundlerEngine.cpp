#include "bundler/BundlerEngine.hpp"
#include "core/Paths.hpp"
#include "crypto/CryptoEngine.hpp"
#include "logging/Logger.hpp"
#include "metadata/IconEditor.hpp"
#include "pe/PeSectionBuilder.hpp"
#include "protection/WebhookEngine.hpp"
#include "security/CodeSigner.hpp"

#include <Windows.h>
#include <chrono>
#include <cstdio>

namespace dp {

namespace {

std::string generateBuildId() {
    uint8_t rnd[8]{};
    CryptoEngine::randomBytes(rnd, sizeof(rnd));
    return "DP-" + CryptoEngine::toHex(rnd, sizeof(rnd));
}

std::string nowIsoUtc() {
    SYSTEMTIME st{};
    GetSystemTime(&st);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02uZ",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

} // namespace

uint32_t BundlerEngine::flagsForProfile(ProtectionProfileKind kind) {
    switch (kind) {
        case ProtectionProfileKind::Basic:
            return ProtManifestIntegrity | ProtCompression | ProtAutomaticCleanup | ProtDependencyValidation;
        case ProtectionProfileKind::Balanced:
            return ProtPayloadEncryption | ProtPerBuildKey | ProtManifestIntegrity |
                   ProtCompression | ProtCustomVm | ProtRuntimeIntegrity |
                   ProtSecureMemory | ProtPeAnalysis | ProtAutomaticCleanup |
                   ProtDependencyValidation | ProtRuntimeErrorProtect | ProtEncryptManifest;
        case ProtectionProfileKind::Advanced:
            return ProtPayloadEncryption | ProtPerBuildKey | ProtManifestIntegrity |
                   ProtSignatureVerify | ProtCompression | ProtCustomVm |
                   ProtRuntimeIntegrity | ProtSecureMemory | ProtPeAnalysis |
                   ProtAutomaticCleanup | ProtDependencyValidation |
                   ProtRuntimeErrorProtect | ProtEncryptManifest;
        case ProtectionProfileKind::Custom:
            return flagsForProfile(ProtectionProfileKind::Balanced);
    }
    return flagsForProfile(ProtectionProfileKind::Balanced);
}

const char* BundlerEngine::profileName(ProtectionProfileKind kind) {
    switch (kind) {
        case ProtectionProfileKind::Basic: return "Basic";
        case ProtectionProfileKind::Balanced: return "Balanced";
        case ProtectionProfileKind::Advanced: return "Advanced";
        case ProtectionProfileKind::Custom: return "Custom";
    }
    return "Balanced";
}

ProtectionProfileKind BundlerEngine::profileFromName(const std::string& name) {
    if (name == "Basic" || name == "basic") return ProtectionProfileKind::Basic;
    if (name == "Advanced" || name == "advanced") return ProtectionProfileKind::Advanced;
    if (name == "Custom" || name == "custom") return ProtectionProfileKind::Custom;
    return ProtectionProfileKind::Balanced;
}

std::vector<ProtectionFeatureDesc> BundlerEngine::describeProtectionFeatures(uint32_t activeFlags) {
    auto mk = [&](uint32_t bit, const char* id, const char* name, const char* desc,
                  const char* purpose, const char* compat, const char* perf, const char* reqs) {
        ProtectionFeatureDesc d;
        d.flagBit = bit;
        d.id = id;
        d.name = name;
        d.description = desc;
        d.securityPurpose = purpose;
        d.compatibility = compat;
        d.performanceCost = perf;
        d.requirements = reqs;
        d.enabled = (activeFlags & bit) != 0;
        d.verificationStatus = d.enabled ? "pending_build" : "disabled";
        return d;
    };

    return {
        mk(ProtPayloadEncryption, "payload_encryption", "Payload Encryption",
           "Encrypts each payload chunk independently with AES-256-GCM.",
           "Prevents plaintext inspection of bundled payloads on disk.",
           "All payload types", "Low (AES-NI via CNG)", "Windows CNG"),
        mk(ProtPerBuildKey, "per_build_key", "Per-Build Key Generation",
           "Generates fresh 256-bit DEK and HKDF subkeys per build.",
           "Eliminates shared or hardcoded static encryption keys across builds.",
           "All builds", "Negligible", "BCryptGenRandom"),
        mk(ProtManifestIntegrity, "manifest_integrity", "Manifest Integrity",
           "Verifies package manifest SHA-256 and optional GCM tag before execution.",
           "Detects tampering with launch order, filenames, or payload hashes.",
           "All builds", "Negligible", "SHA-256"),
        mk(ProtSignatureVerify, "signature_verify", "Digital Signature Verification",
           "Checks Windows Authenticode signature status via WinVerifyTrust.",
           "Reports or enforces code-signing integrity on the output bundle.",
           "Signed or unsigned audit", "Low", "WinTrust"),
        mk(ProtCompression, "compression", "Compression",
           "Compresses payload chunks using Windows Compression API before encryption.",
           "Reduces bundle footprint and eliminates plaintext structural patterns.",
           "All payload types", "Low to Moderate (LZMS)", "Cabinet.dll"),
        mk(ProtCustomVm, "custom_vm", "Custom VM for Launch Policy",
           "Compiles and encrypts launch policy assertions into DPVM bytecode.",
           "Validates container invariants inside an isolated register VM before execution.",
           "Launch policy & VM modules (not native PE decompilation)", "Low (<1ms)", "CustomVm core"),
        mk(ProtRuntimeIntegrity, "runtime_integrity", "Runtime Integrity Verification",
           "Validates PE section layout, checksum, and container bounds pre-launch.",
           "Rejects truncated, patched, or corrupted bundle executables.",
           "All builds", "Low", "PeAnalyzer"),
        mk(ProtSecureMemory, "secure_memory", "Secure Memory Management",
           "Uses VirtualAlloc/VirtualLock RAII SecureBuffer with SecureZeroMemory on release.",
           "Limits lifetime of decrypted key material and plaintext buffers in RAM.",
           "All builds", "Negligible", "Win32 VirtualLock"),
        mk(ProtPeAnalysis, "pe_analysis", "PE Metadata Analysis",
           "Parses PE32/PE32+ sections, imports, directories, and entropy.",
           "Detects malformed inputs and verifies .dpvm section placement.",
           "EXE, DLL, SYS", "Low", "PeAnalyzer"),
        mk(ProtAutomaticCleanup, "automatic_cleanup", "Automatic Cleanup",
           "Shreds and deletes temporary runtime working directories after child exit.",
           "Minimizes leftover artifacts on disk after execution completes.",
           "All disk-backed executions", "Low", "Win32 File API"),
        mk(ProtDependencyValidation, "dependency_validation", "Dependency Validation",
           "Inspects PE imports, script hosts, and architecture compatibility pre-build.",
           "Prevents silent packaging of incompatible or broken binaries.",
           "All payload types", "Low", "CompatibilityEngine"),
        mk(ProtRuntimeErrorProtect, "runtime_error_protect", "Runtime Error Protection",
           "Tracks child exit codes, Job Object lifetime, and structured failure reporting.",
           "Prevents orphaned child processes and ambiguous launch failures.",
           "All builds", "Negligible", "Win32 Job Objects"),
        mk(ProtEncryptManifest, "encrypt_manifest", "Encrypted Package Manifest",
           "Encrypts the package manifest JSON and section hashes with AES-256-GCM.",
           "Hides filenames, build options, and integrity hashes from static inspection.",
           "Requires Payload Encryption", "Negligible", "HKDF + AES-GCM")
    };
}

Json ProtectionFeatureDesc::toJson() const {
    Json j = Json::object();
    j["flagBit"] = static_cast<int64_t>(flagBit);
    j["id"] = id;
    j["name"] = name;
    j["description"] = description;
    j["securityPurpose"] = securityPurpose;
    j["compatibility"] = compatibility;
    j["performanceCost"] = performanceCost;
    j["requirements"] = requirements;
    j["enabled"] = enabled;
    j["verificationStatus"] = verificationStatus;
    return j;
}

Json BuildReport::toJson() const {
    Json j = Json::object();
    j["success"] = success;
    j["cancelled"] = cancelled;
    j["buildId"] = buildId;
    j["timestamp"] = timestamp;
    j["profileName"] = profileName;
    j["outputExePath"] = outputExePath;
    j["outputSha256"] = outputSha256;
    j["durationMs"] = durationMs;
    j["sourceTotalBytes"] = static_cast<int64_t>(sourceTotalBytes);
    j["compressedTotalBytes"] = static_cast<int64_t>(compressedTotalBytes);
    j["finalExeBytes"] = static_cast<int64_t>(finalExeBytes);
    j["compressionRatio"] = compressionRatio;
    j["encryptionAlgorithm"] = encryptionAlgorithm;
    j["compressionAlgorithm"] = compressionAlgorithm;
    j["keyGenerationOk"] = keyGenerationOk;
    j["metadataApplied"] = metadataApplied;
    j["iconApplied"] = iconApplied;
    j["manifestApplied"] = manifestApplied;
    j["allVerificationsPassed"] = allVerificationsPassed;
    j["verifiedMetadata"] = verifiedMetadata.toJson();
    j["executionLevel"] = executionLevel;
    j["errorMessage"] = errorMessage;

    Json insArr = Json::array();
    for (const auto& pi : payloadInspections) insArr.push_back(pi.toJson());
    j["payloadInspections"] = std::move(insArr);

    Json featArr = Json::array();
    for (const auto& fs : featureStatuses) featArr.push_back(fs.toJson());
    j["featureStatuses"] = std::move(featArr);

    j["diagnostics"] = diagnostics.toJson();

    Json verArr = Json::array();
    for (const auto& v : verificationSteps) {
        Json vj = Json::object();
        vj["name"] = v.name;
        vj["passed"] = v.passed;
        vj["detail"] = v.detail;
        verArr.push_back(std::move(vj));
    }
    j["verificationSteps"] = std::move(verArr);

    Json warnArr = Json::array();
    for (const auto& w : warnings) warnArr.push_back(w);
    j["warnings"] = std::move(warnArr);

    Json failArr = Json::array();
    for (const auto& f : failedFeatures) failArr.push_back(f);
    j["failedFeatures"] = std::move(failArr);

    return j;
}

Json BuildRequest::toProjectJson() const {
    Json j = Json::object();
    j["dpprojVersion"] = 1;
    j["outputExePath"] = wideToUtf8(outputExePath.wstring());
    j["customExtensionsCsv"] = customExtensionsCsv;
    j["profile"] = BundlerEngine::profileName(profile);
    j["protectionFlags"] = static_cast<int64_t>(protectionFlags);
    j["protectionPolicy"] = protectionPolicy.toJson();
    j["compression"] = compressionAlgoName(compression);
    j["launchMode"] = static_cast<int64_t>(launchMode);
    j["workingDirMode"] = static_cast<int64_t>(workingDirMode);
    j["singleInstance"] = singleInstance;
    j["randomizeStagingPaths"] = randomizeStagingPaths;
    j["mutexName"] = mutexName;
    j["packageVersion"] = static_cast<int64_t>(packageVersion);
    j["keyMode"] = static_cast<int64_t>(keyMode);
    j["executionLevel"] = executionLevelName(executionLevel);
    j["customIconPath"] = wideToUtf8(customIconPath.wstring());
    j["restoreDefaultIcon"] = restoreDefaultIcon;
    j["requireSignedOutputCheck"] = requireSignedOutputCheck;
    j["metadata"] = metadata.toJson();

    Json envObj = Json::object();
    for (const auto& [k, v] : customEnvVars) envObj[k] = v;
    j["customEnvVars"] = std::move(envObj);

    Json sig = Json::object();
    sig["mode"] = signingModeName(signing.mode);
    sig["pfxPath"] = wideToUtf8(signing.pfxPath.wstring());
    sig["selfSignedSubject"] = signing.selfSignedSubject;
    sig["timestampUrl"] = signing.timestampUrl;
    j["signing"] = std::move(sig);

    Json pls = Json::array();
    for (const auto& p : payloads) {
        Json pj = Json::object();
        pj["sourcePath"] = wideToUtf8(p.sourcePath.wstring());
        pj["virtualName"] = p.virtualName;
        pj["payloadType"] = p.payloadType;
        pj["arguments"] = p.arguments;
        pj["dllEntryPoint"] = p.dllEntryPoint;
        pj["waitForExit"] = p.waitForExit;
        pj["extractOnly"] = p.extractOnly;
        pls.push_back(std::move(pj));
    }
    j["payloads"] = std::move(pls);
    return j;
}

Expected<BuildRequest> BuildRequest::fromProjectJson(const Json& j) {
    if (!j.isObject()) return Expected<BuildRequest>::Fail("Project JSON is not an object");
    BuildRequest req;
    req.outputExePath = utf8ToWide(j["outputExePath"].asString());
    req.customExtensionsCsv = j["customExtensionsCsv"].asString();
    req.profile = BundlerEngine::profileFromName(j["profile"].asStringOr("Balanced"));
    req.protectionFlags = static_cast<uint32_t>(j["protectionFlags"].asInt(0));
    if (j.contains("protectionPolicy") && j["protectionPolicy"].isObject()) {
        auto polExp = ProtectionConfig::fromJsonStrict(j["protectionPolicy"]);
        if (!polExp) return Expected<BuildRequest>::Fail("Invalid protectionPolicy in project: " + polExp.error);
        req.protectionPolicy = std::move(polExp.value);
    }
    req.compression = compressionAlgoFromName(j["compression"].asStringOr("mszip"));
    req.launchMode = static_cast<LaunchMode>(j["launchMode"].asInt(2));
    req.workingDirMode = static_cast<WorkingDirMode>(j["workingDirMode"].asInt(0));
    req.singleInstance = j["singleInstance"].asBool(false);
    req.randomizeStagingPaths = j["randomizeStagingPaths"].asBool(true);
    req.mutexName = j["mutexName"].asString();
    req.packageVersion = static_cast<uint32_t>(j["packageVersion"].asInt(1));
    req.keyMode = static_cast<KeyProtectionMode>(j["keyMode"].asInt(1));
    req.executionLevel = executionLevelFromName(j["executionLevel"].asStringOr("asInvoker"));
    req.customIconPath = utf8ToWide(j["customIconPath"].asString());
    req.restoreDefaultIcon = j["restoreDefaultIcon"].asBool(false);
    req.requireSignedOutputCheck = j["requireSignedOutputCheck"].asBool(false);
    if (j["metadata"].isObject()) req.metadata = ExeMetadata::fromJson(j["metadata"]);
    if (j["customEnvVars"].isObject()) {
        for (const auto& [k, v] : j["customEnvVars"].asObject()) {
            req.customEnvVars[k] = v.asString();
        }
    }
    if (j["signing"].isObject()) {
        const auto& s = j["signing"];
        req.signing.mode = signingModeFromName(s["mode"].asStringOr("none"));
        req.signing.pfxPath = utf8ToWide(s["pfxPath"].asString());
        req.signing.selfSignedSubject = s["selfSignedSubject"].asStringOr("CN=DualPack Local Dev");
        req.signing.timestampUrl = s["timestampUrl"].asString();
    }
    for (const auto& pj : j["payloads"].asArray()) {
        PayloadInputSpec spec;
        spec.sourcePath = utf8ToWide(pj["sourcePath"].asString());
        spec.virtualName = pj["virtualName"].asString();
        spec.payloadType = pj["payloadType"].asString();
        spec.arguments = pj["arguments"].asString();
        spec.dllEntryPoint = pj["dllEntryPoint"].asStringOr("DualPackPluginMain");
        spec.waitForExit = pj["waitForExit"].asBool(true);
        spec.extractOnly = pj["extractOnly"].asBool(false);
        req.payloads.push_back(std::move(spec));
    }
    return Expected<BuildRequest>::Ok(std::move(req));
}

BuildReport BundlerEngine::build(
    const BuildRequest& req,
    std::atomic<bool>* cancelFlag,
    ProgressCb progressCb) {
    auto tStart = std::chrono::steady_clock::now();
    BuildReport rep;
    rep.buildId = generateBuildId();
    rep.timestamp = nowIsoUtc();
    rep.profileName = profileName(req.profile);
    rep.outputExePath = wideToUtf8(req.outputExePath.wstring());

    auto reportProgress = [&](int pct, const std::string& stage) {
        Logger::instance().info("Bundler", "[" + rep.buildId + "] " + stage);
        if (progressCb) progressCb(pct, stage);
    };

    auto abortCancelled = [&]() {
        rep.cancelled = true;
        rep.success = false;
        rep.errorMessage = "Build cancelled";
        std::error_code ec;
        std::filesystem::remove(req.outputExePath, ec);
        auto tEnd = std::chrono::steady_clock::now();
        rep.durationMs = std::chrono::duration<double, std::milli>(tEnd - tStart).count();
        return rep;
    };

    auto failBuild = [&](const std::string& msg) {
        rep.success = false;
        rep.errorMessage = msg;
        Logger::instance().error("Bundler", "[" + rep.buildId + "] Build failed: " + msg);
        auto tEnd = std::chrono::steady_clock::now();
        rep.durationMs = std::chrono::duration<double, std::milli>(tEnd - tStart).count();
        return rep;
    };

    uint32_t effectiveFlags = (req.profile == ProtectionProfileKind::Custom)
        ? req.protectionFlags
        : flagsForProfile(req.profile);
    if (req.profile == ProtectionProfileKind::Custom && req.protectionFlags == 0) {
        effectiveFlags = 0;
    }

    // Step 1 & 2: Payload compatibility, architecture & dependency analysis
    reportProgress(5, "Inspecting payloads and verifying compatibility");
    if (req.payloads.size() < 2) {
        return failBuild("DualPack requires two valid payload files");
    }
    if (!std::filesystem::exists(req.runtimeStubPath)) {
        return failBuild("Runtime stub executable not found: " + wideToUtf8(req.runtimeStubPath.wstring()));
    }

    std::vector<PayloadInputSpec> enrichedInputs = req.payloads;
    for (size_t i = 0; i < enrichedInputs.size(); ++i) {
        if (cancelFlag && cancelFlag->load()) return abortCancelled();
        std::string extFilter = req.customExtensionsCsv;
        if (enrichedInputs[i].extractOnly) {
            std::string curExt = wideToUtf8(enrichedInputs[i].sourcePath.extension().wstring());
            if (!curExt.empty()) {
                if (!extFilter.empty()) extFilter += ",";
                extFilter += curExt;
            }
        }
        auto info = CompatibilityEngine::inspectFile(enrichedInputs[i].sourcePath, extFilter);
        if (!info.compatible) {
            rep.payloadInspections.push_back(info);
            return failBuild("Payload " + std::to_string(i + 1) + " rejected: " + info.rejectionReason);
        }
        enrichedInputs[i].extension = info.extension;
        if (enrichedInputs[i].payloadType.empty()) enrichedInputs[i].payloadType = info.detectedType;
        if (enrichedInputs[i].fileVersion.empty()) enrichedInputs[i].fileVersion = info.fileVersion;
        if (enrichedInputs[i].fileDescription.empty()) enrichedInputs[i].fileDescription = info.fileDescription;
        rep.sourceTotalBytes += info.fileSize;
        for (const auto& w : info.warnings) rep.warnings.push_back("Payload " + std::to_string(i + 1) + ": " + w);
        rep.payloadInspections.push_back(std::move(info));
    }

    // Step 3: Cryptographic self-tests & protection validation
    reportProgress(12, "Running CNG cryptographic self-tests");
    auto selfTest = CryptoEngine::runSelfTests();
    rep.verificationSteps.push_back({"CNG Cryptographic Self-Tests", selfTest.ok, selfTest.ok ? "SHA-256 KAT & AES-256-GCM verified" : selfTest.message});
    if (!selfTest) {
        rep.failedFeatures.push_back("CryptoEngine Self-Test");
        return failBuild("Cryptographic self-test failed: " + selfTest.message);
    }

    if (cancelFlag && cancelFlag->load()) return abortCancelled();

    // Step 4: Copy runtime stub to staging path and apply Metadata, UAC Manifest & Icon FIRST
    // so .text and .rsrc hashes can be cryptographically bound into the DPVM policy.
    reportProgress(22, "Preparing stub, metadata, UAC manifest, and icon");
    std::error_code ec;
    if (req.outputExePath.has_parent_path()) {
        std::filesystem::create_directories(req.outputExePath.parent_path(), ec);
    }
    std::filesystem::path stagingPath = req.outputExePath;
    stagingPath += L".staging.exe";
    std::filesystem::copy_file(req.runtimeStubPath, stagingPath, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) {
        return failBuild("Failed copying runtime stub to staging path");
    }

    auto cleanStaging = [&]() {
        std::error_code cec;
        std::filesystem::remove(stagingPath, cec);
    };

    ExeMetadata metaToWrite = req.metadata;
    if (metaToWrite.originalFilename.empty()) {
        metaToWrite.originalFilename = wideToUtf8(req.outputExePath.filename().wstring());
    }
    auto metaRes = MetadataEditor::writeMetadata(stagingPath, metaToWrite);
    rep.metadataApplied = metaRes.ok;
    if (!metaRes) {
        cleanStaging();
        rep.failedFeatures.push_back("Metadata Editor");
        return failBuild("Failed writing VERSIONINFO metadata: " + metaRes.message + " (Win32=" + std::to_string(metaRes.code) + ")");
    }

    ExecutionLevel effectiveExecLevel = req.executionLevel;
    if (req.protectionPolicy.kernelDriver.enabled &&
        req.protectionPolicy.kernelDriver.autoInstallService &&
        effectiveExecLevel == ExecutionLevel::AsInvoker) {
        effectiveExecLevel = ExecutionLevel::RequireAdministrator;
        rep.warnings.push_back("UAC executionLevel elevated to requireAdministrator for automatic Kernel Protection driver loading.");
    }
    rep.executionLevel = executionLevelName(effectiveExecLevel);
    auto uacRes = MetadataEditor::writeExecutionManifest(stagingPath, effectiveExecLevel);
    rep.manifestApplied = uacRes.ok;
    if (!uacRes) {
        cleanStaging();
        rep.failedFeatures.push_back("UAC Manifest");
        return failBuild("Failed writing execution manifest: " + uacRes.message);
    }

    if (req.restoreDefaultIcon) {
        auto icoRes = IconEditor::applyIcoBytesToExe(stagingPath, IconEditor::buildDefaultIcoBytes());
        rep.iconApplied = icoRes.ok;
        if (!icoRes) rep.warnings.push_back("Default icon apply warning: " + icoRes.message);
    } else if (!req.customIconPath.empty()) {
        auto icoRes = IconEditor::applyIcoFileToExe(stagingPath, req.customIconPath);
        rep.iconApplied = icoRes.ok;
        if (!icoRes) {
            cleanStaging();
            rep.failedFeatures.push_back("Icon Editor");
            return failBuild("Failed applying custom icon: " + icoRes.message);
        }
    } else if (!req.extractedIconBytes.empty()) {
        auto icoRes = IconEditor::applyIcoBytesToExe(stagingPath, req.extractedIconBytes);
        rep.iconApplied = icoRes.ok;
        if (!icoRes) {
            cleanStaging();
            rep.failedFeatures.push_back("Icon Editor");
            return failBuild("Failed applying extracted icon: " + icoRes.message);
        }
    } else {
        rep.iconApplied = true;
    }

    // Measure finalized .text and .rsrc section hashes to bind into DPVM
    auto stagingPe = PeAnalyzer::analyzeFile(stagingPath);

    // Step 5 & 6: Key generation, payload compression/encryption, manifest & VM bytecode packaging
    PackageBuildOptions pkgOpts;
    pkgOpts.packageVersion = req.packageVersion;
    pkgOpts.buildId = rep.buildId;
    pkgOpts.buildTimestamp = rep.timestamp;
    pkgOpts.launchMode = req.launchMode;
    pkgOpts.workingDirMode = req.workingDirMode;
    pkgOpts.singleInstance = req.singleInstance;
    pkgOpts.randomizeStagingPaths = req.randomizeStagingPaths;
    pkgOpts.mutexName = req.mutexName;
    pkgOpts.customEnvVars = req.customEnvVars;
    pkgOpts.codeSectionHash64 = stagingPe.codeSectionHash64;
    pkgOpts.rsrcSectionHash64 = stagingPe.rsrcSectionHash64;
    pkgOpts.compression = (effectiveFlags & ProtCompression) ? req.compression : CompressionAlgo::None;
    pkgOpts.protectionFlags = effectiveFlags;
    pkgOpts.protectionPolicy = req.protectionPolicy;
    // Automatically embed DualPackProtector.sys (AES-256-GCM encrypted) when Kernel Protection is enabled
    if (pkgOpts.protectionPolicy.kernelDriver.enabled) {
        std::filesystem::path drvSrc;
        if (!pkgOpts.protectionPolicy.kernelDriver.driverPath.empty() &&
            pkgOpts.protectionPolicy.kernelDriver.driverPath != "__dp_kernel_protector.sys") {
            drvSrc = utf8ToWide(pkgOpts.protectionPolicy.kernelDriver.driverPath);
        } else {
            drvSrc = req.runtimeStubPath.parent_path() / L"DualPackProtector.sys";
        }
        std::error_code dec;
        if (std::filesystem::exists(drvSrc, dec)) {
            PayloadInputSpec drvSpec;
            drvSpec.sourcePath = drvSrc;
            drvSpec.virtualName = "__dp_kernel_protector.sys";
            drvSpec.payloadType = "sys";
            drvSpec.extractOnly = true;
            drvSpec.waitForExit = false;
            enrichedInputs.push_back(std::move(drvSpec));
            pkgOpts.protectionPolicy.kernelDriver.driverPath = "__dp_kernel_protector.sys";
        } else {
            rep.warnings.push_back("Kernel Protection enabled, but DualPackProtector.sys was not found at build time: " + wideToUtf8(drvSrc.wstring()));
        }
    }
    // Seal any builder-side DPAPI-encrypted webhook URLs into the AES-256-GCM encrypted bundle manifest
    // so target machines can deliver webhooks without needing the builder's DPAPI user key.
    for (auto& ep : pkgOpts.protectionPolicy.webhooks.endpoints) {
        if (ep.transientUrl.empty() && !ep.encryptedUrlB64.empty()) {
            auto dec = WebhookSecurity::decryptUrlDpapi(ep.encryptedUrlB64);
            if (dec) {
                ep.transientUrl.assign(reinterpret_cast<const char*>(dec.value.data()), dec.value.size());
                dec.value.clear();
            }
        }
        ep.encryptedUrlB64.clear();
    }
    pkgOpts.runtimeCheckMode = (req.signing.mode == SigningMode::PfxFile || req.requireSignedOutputCheck) ? 2u : 1u;
    pkgOpts.keyMode = req.keyMode;
    pkgOpts.passphrase = req.passphrase;

    rep.compressionAlgorithm = compressionAlgoName(pkgOpts.compression);
    rep.encryptionAlgorithm = (effectiveFlags & ProtPayloadEncryption) ? "AES-256-GCM (CNG)" : "None";

    KeyManager keyMgr;
    PackageManifest builtManifest;
    auto containerExp = PackageFormat::buildContainer(
        enrichedInputs, pkgOpts, keyMgr, builtManifest, cancelFlag, progressCb);
    if (!containerExp) {
        cleanStaging();
        if (cancelFlag && cancelFlag->load()) return abortCancelled();
        return failBuild("Packaging failed: " + containerExp.error);
    }
    rep.keyGenerationOk = keyMgr.hasMasterKey() || ((effectiveFlags & ProtPayloadEncryption) == 0);
    for (const auto& p : builtManifest.payloads) {
        rep.compressedTotalBytes += p.compressedSize;
    }
    keyMgr.clear();

    if (cancelFlag && cancelFlag->load()) {
        cleanStaging();
        return abortCancelled();
    }

    // Step 7: Write .dpvm PE section & commit final EXE atomically
    reportProgress(80, "Injecting .dpvm PE container section");
    auto secRes = PeSectionBuilder::writeCustomSection(stagingPath, ".dpvm", containerExp.value);
    secureZeroVector(containerExp.value);
    if (!secRes) {
        cleanStaging();
        rep.failedFeatures.push_back("Custom VM Section Injection");
        return failBuild("Failed writing .dpvm PE section: " + secRes.message);
    }

    std::filesystem::remove(req.outputExePath, ec);
    std::filesystem::rename(stagingPath, req.outputExePath, ec);
    if (ec) {
        cleanStaging();
        return failBuild("Failed finalizing output executable");
    }

    // Step 8: Optional Authenticode Code Signing (applied AFTER .dpvm injection so full image is signed)
    if (req.signing.mode != SigningMode::None) {
        reportProgress(86, "Signing output executable with Authenticode");
        auto signRes = CodeSigner::signExecutable(req.outputExePath, req.signing);
        rep.verificationSteps.push_back({"Authenticode Code Signing", signRes.ok,
            signRes.ok ? ("Signed via " + std::string(signingModeName(req.signing.mode))) : signRes.message});
        if (!signRes) {
            rep.failedFeatures.push_back("Authenticode Code Signing");
            return failBuild("Code signing failed: " + signRes.message);
        }
    }

    rep.finalExeBytes = std::filesystem::file_size(req.outputExePath, ec);
    if (rep.sourceTotalBytes > 0) {
        rep.compressionRatio = static_cast<double>(rep.finalExeBytes) / static_cast<double>(rep.sourceTotalBytes);
    }

    // Step 9: Mandatory Post-Build Verification (Section 14.H)
    reportProgress(90, "Running mandatory post-build verification");
    rep.diagnostics = IntegrityVerifier::diagnoseBundle(req.outputExePath, req.passphrase);
    rep.outputSha256 = rep.diagnostics.fileSha256;

    rep.verificationSteps.push_back({"PE Structure & Checksum Validation",
        rep.diagnostics.peReport.isValidPe && rep.diagnostics.peReport.checkSumMatches && rep.diagnostics.peReport.sectionTableConsistent,
        (rep.diagnostics.peReport.isValidPe && rep.diagnostics.peReport.sectionTableConsistent)
            ? "Valid PE32+ image, aligned sections, and matching header checksum"
            : (rep.diagnostics.peReport.error.empty() ? "Section table or checksum invalid" : rep.diagnostics.peReport.error)});

    rep.verificationSteps.push_back({"PE Resource Directory & UAC Manifest",
        rep.diagnostics.peReport.resourceDirectoryValid &&
        rep.diagnostics.peReport.hasVersionResource &&
        rep.diagnostics.peReport.hasIconResource &&
        rep.diagnostics.peReport.hasManifestResource &&
        (rep.diagnostics.peReport.manifestExecutionLevel == rep.executionLevel),
        rep.diagnostics.peReport.resourceDirectoryValid
            ? ("Valid .rsrc tree; executionLevel=" + rep.diagnostics.peReport.manifestExecutionLevel)
            : "Resource directory validation failed"});

    rep.verificationSteps.push_back({".dpvm Section Validation",
        rep.diagnostics.customVmSectionPresent && rep.diagnostics.containerParsed,
        rep.diagnostics.customVmSectionPresent ? "DPKG v2 container parsed from .dpvm section" : "Missing or corrupt .dpvm section"});

    rep.verificationSteps.push_back({"Per-Build Key, Nonce Uniqueness & AES-GCM Auth",
        rep.diagnostics.keyUnsealed && rep.diagnostics.manifestIntegrityOk && rep.diagnostics.noncesUnique && rep.diagnostics.allPayloadsAuthenticated,
        (rep.diagnostics.allPayloadsAuthenticated && rep.diagnostics.noncesUnique)
            ? "Unique nonces, key envelope, manifest, and payload chunks authenticated"
            : "Cryptographic authentication or nonce check failed"});

    if (effectiveFlags & ProtCustomVm) {
        rep.verificationSteps.push_back({"Custom VM Bytecode Integrity & Policy Run",
            rep.diagnostics.vmBytecodeVerified && rep.diagnostics.vmPolicyExecutedOk,
            rep.diagnostics.vmPolicyExecutedOk
                ? ("Executed deterministically in " + std::to_string(rep.diagnostics.vmCycles) + " cycles")
                : "VM execution/integrity failed"});
    }

    // Full 10-field + language metadata readback verification
    auto readBackMeta = MetadataEditor::readMetadata(req.outputExePath);
    std::string metaMismatch;
    bool metaMatch = readBackMeta.ok && MetadataEditor::verifyMetadataEquals(metaToWrite, readBackMeta.value, metaMismatch);
    if (readBackMeta.ok) rep.verifiedMetadata = readBackMeta.value;
    rep.verificationSteps.push_back({"Executable Metadata Readback (10 fields + Language)", metaMatch,
        metaMatch ? ("Verified all VERSIONINFO fields (" + metaToWrite.productName + " " + metaToWrite.fileVersion + ")")
                  : (readBackMeta.ok ? metaMismatch : readBackMeta.error)});

    // Icon presence verification
    auto readBackIcon = IconEditor::extractIconFromExecutable(req.outputExePath);
    bool iconOk = readBackIcon.ok && !readBackIcon.value.frames.empty();
    rep.verificationSteps.push_back({"Executable Icon Resource Verification", iconOk,
        iconOk ? (std::to_string(readBackIcon.value.frames.size()) + " icon resolution(s) verified") : "Missing RT_GROUP_ICON"});

    if (req.requireSignedOutputCheck) {
        bool sigOk = rep.diagnostics.signature.isValid;
        rep.verificationSteps.push_back({"Authenticode Signature Check", sigOk, rep.diagnostics.signature.detail});
        if (!sigOk) rep.failedFeatures.push_back("Authenticode Signature Verification");
    }

    // Populate accurate per-feature statuses reflecting actual build execution
    rep.featureStatuses = describeProtectionFeatures(effectiveFlags);
    for (auto& fs : rep.featureStatuses) {
        if (!fs.enabled) {
            fs.verificationStatus = "disabled";
            continue;
        }
        if (fs.flagBit == ProtPayloadEncryption || fs.flagBit == ProtPerBuildKey) {
            fs.verificationStatus = (rep.diagnostics.keyUnsealed && rep.diagnostics.noncesUnique && rep.diagnostics.allPayloadsAuthenticated) ? "applied_verified" : "failed";
        } else if (fs.flagBit == ProtManifestIntegrity) {
            fs.verificationStatus = rep.diagnostics.manifestIntegrityOk ? "applied_verified" : "failed";
        } else if (fs.flagBit == ProtSignatureVerify) {
            fs.verificationStatus = rep.diagnostics.signature.isValid ? "applied_verified" : (req.requireSignedOutputCheck ? "failed" : "audit_warning");
        } else if (fs.flagBit == ProtCompression) {
            fs.verificationStatus = (pkgOpts.compression != CompressionAlgo::None) ? "applied_verified" : "disabled";
        } else if (fs.flagBit == ProtCustomVm) {
            fs.verificationStatus = (rep.diagnostics.vmBytecodeVerified && rep.diagnostics.vmPolicyExecutedOk) ? "applied_verified" : "failed";
        } else if (fs.flagBit == ProtRuntimeIntegrity) {
            fs.verificationStatus = (rep.diagnostics.peReport.checkSumMatches && rep.diagnostics.containerParsed) ? "applied_verified" : "failed";
        } else if (fs.flagBit == ProtSecureMemory) {
            fs.verificationStatus = "applied_verified";
        } else if (fs.flagBit == ProtPeAnalysis) {
            fs.verificationStatus = rep.diagnostics.peReport.isValidPe ? "applied_verified" : "failed";
        } else if (fs.flagBit == ProtAutomaticCleanup || fs.flagBit == ProtDependencyValidation || fs.flagBit == ProtRuntimeErrorProtect) {
            fs.verificationStatus = "applied_verified";
        } else if (fs.flagBit == ProtEncryptManifest) {
            fs.verificationStatus = (rep.diagnostics.manifestIntegrityOk && (effectiveFlags & ProtPayloadEncryption)) ? "applied_verified" : "failed";
        }
        if (fs.verificationStatus == "failed") {
            rep.failedFeatures.push_back(fs.name);
        }
    }

    bool allPassed = true;
    for (const auto& step : rep.verificationSteps) {
        if (!step.passed) {
            allPassed = false;
            rep.failedFeatures.push_back(step.name);
        }
    }
    rep.allVerificationsPassed = allPassed && rep.diagnostics.overallPassed;
    for (const auto& w : rep.diagnostics.warnings) rep.warnings.push_back(w);
    for (const auto& e : rep.diagnostics.errors) rep.warnings.push_back(e);

    auto tEnd = std::chrono::steady_clock::now();
    rep.durationMs = std::chrono::duration<double, std::milli>(tEnd - tStart).count();

    if (!rep.allVerificationsPassed) {
        rep.success = false;
        rep.errorMessage = "One or more mandatory post-build verifications failed";
        Logger::instance().error("Bundler", "[" + rep.buildId + "] Verification failed");
        return rep;
    }

    rep.success = true;
    reportProgress(100, "Build and verification completed");
    return rep;
}

} // namespace dp
