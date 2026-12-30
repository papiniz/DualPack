#include "runtime/RuntimeEngine.hpp"
#include "core/Paths.hpp"
#include "core/SecureBuffer.hpp"
#include "crypto/CryptoEngine.hpp"
#include "crypto/KeyManager.hpp"
#include "pe/PeAnalyzer.hpp"
#include "pe/PeSectionBuilder.hpp"
#include "process/ProcessManager.hpp"
#include "protection/DebuggerAssessment.hpp"
#include "protection/EventBus.hpp"
#include "protection/IntegrityEngine.hpp"
#include "protection/KernelDriverClient.hpp"
#include "protection/MemoryIntegrity.hpp"
#include "protection/PlaceholderEngine.hpp"
#include "driver/DualPackProtectorShared.h"
#include "protection/ProcessIntegrityMonitor.hpp"
#include "protection/ProcessProtection.hpp"
#include "protection/ProtectionOrchestrator.hpp"
#include "protection/SingleInstanceEngine.hpp"
#include "protection/WebhookEngine.hpp"
#include "vm/CustomVm.hpp"

#include <Windows.h>
#include <AclAPI.h>
#include <ShlObj.h>
#include <Softpub.h>
#include <shellapi.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <algorithm>
#include <cstring>
#include <mutex>
#include <thread>

namespace dp {

namespace {

std::wstring generateUuidName() {
    uint8_t b[16]{};
    CryptoEngine::randomBytes(b, sizeof(b));
    b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);
    b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);
    std::string hex = CryptoEngine::toHex(b, sizeof(b));
    std::string u = hex.substr(0, 8) + "-" + hex.substr(8, 4) + "-" + hex.substr(12, 4) + "-" +
                    hex.substr(16, 4) + "-" + hex.substr(20, 12);
    return utf8ToWide(u);
}

void applyCurrentUserOnlyDirDacl(const std::filesystem::path& dirPath) {
    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) return;
    DWORD needed = 0;
    GetTokenInformation(hTok, TokenUser, nullptr, 0, &needed);
    if (needed == 0) { CloseHandle(hTok); return; }
    std::vector<uint8_t> tokBuf(needed);
    if (!GetTokenInformation(hTok, TokenUser, tokBuf.data(), needed, &needed)) {
        CloseHandle(hTok);
        return;
    }
    CloseHandle(hTok);
    PSID userSid = reinterpret_cast<TOKEN_USER*>(tokBuf.data())->User.Sid;

    BYTE sysSidBuf[SECURITY_MAX_SID_SIZE]{};
    DWORD sysSz = sizeof(sysSidBuf);
    CreateWellKnownSid(WinLocalSystemSid, nullptr, sysSidBuf, &sysSz);

    BYTE admSidBuf[SECURITY_MAX_SID_SIZE]{};
    DWORD admSz = sizeof(admSidBuf);
    CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admSidBuf, &admSz);

    EXPLICIT_ACCESSW ea[3]{};
    const DWORD inheritFlags = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    ea[0].grfAccessPermissions = FILE_ALL_ACCESS;
    ea[0].grfAccessMode = SET_ACCESS;
    ea[0].grfInheritance = inheritFlags;
    ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[0].Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea[0].Trustee.ptstrName = reinterpret_cast<LPWSTR>(userSid);

    ea[1].grfAccessPermissions = FILE_ALL_ACCESS;
    ea[1].grfAccessMode = SET_ACCESS;
    ea[1].grfInheritance = inheritFlags;
    ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea[1].Trustee.ptstrName = reinterpret_cast<LPWSTR>(sysSidBuf);

    ea[2].grfAccessPermissions = FILE_ALL_ACCESS;
    ea[2].grfAccessMode = SET_ACCESS;
    ea[2].grfInheritance = inheritFlags;
    ea[2].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[2].Trustee.TrusteeType = TRUSTEE_IS_ALIAS;
    ea[2].Trustee.ptstrName = reinterpret_cast<LPWSTR>(admSidBuf);

    PACL pAcl = nullptr;
    if (SetEntriesInAclW(3, ea, nullptr, &pAcl) == ERROR_SUCCESS && pAcl) {
        std::wstring mutablePath = dirPath.wstring();
        SetNamedSecurityInfoW(
            mutablePath.data(), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, pAcl, nullptr);
        LocalFree(pAcl);
    }
}

std::filesystem::path createIsolatedTempWorkspace(bool randomizeLocation) {
    std::vector<std::filesystem::path> bases;
    wchar_t tempRoot[MAX_PATH * 2]{};
    DWORD len = GetTempPathW(static_cast<DWORD>(std::size(tempRoot)), tempRoot);
    if (len > 0) bases.emplace_back(tempRoot);
    else bases.push_back(std::filesystem::temp_directory_path());

    if (randomizeLocation) {
        PWSTR localApp = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localApp)) && localApp) {
            bases.push_back(std::filesystem::path(localApp) / L"Temp");
            bases.push_back(std::filesystem::path(localApp));
            CoTaskMemFree(localApp);
        }
        PWSTR roamingApp = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &roamingApp)) && roamingApp) {
            bases.push_back(std::filesystem::path(roamingApp));
            CoTaskMemFree(roamingApp);
        }
    }

    uint8_t rnd[8]{};
    CryptoEngine::randomBytes(rnd, sizeof(rnd));
    size_t baseIdx = randomizeLocation ? (rnd[0] % bases.size()) : 0;

    std::error_code ec;
    std::filesystem::path chosenBase = bases[baseIdx];
    std::filesystem::create_directories(chosenBase, ec);
    if (ec) {
        chosenBase = bases[0];
        std::filesystem::create_directories(chosenBase, ec);
    }

    std::wstring folder = randomizeLocation
        ? generateUuidName()
        : (L"DualPack_" + std::to_wstring(GetCurrentProcessId()) + L"_" + utf8ToWide(CryptoEngine::toHex(rnd + 1, 6)));
    std::filesystem::path dir = chosenBase / folder;
    std::filesystem::create_directories(dir, ec);
    if (!ec) {
        applyCurrentUserOnlyDirDacl(dir);
        // Best-effort OS-level NTFS EFS encryption (transparent on Windows Pro/Enterprise; harmless no-op on Home)
        EncryptFileW(dir.c_str());
        if (randomizeLocation) {
            SetFileAttributesW(dir.c_str(), FILE_ATTRIBUTE_HIDDEN);
        }
    }
    return dir;
}

std::wstring buildRandomFilenameWithExt(const std::string& virtualName) {
    uint8_t rnd[8]{};
    CryptoEngine::randomBytes(rnd, sizeof(rnd));
    std::filesystem::path vp(utf8ToWide(virtualName));
    std::wstring ext = vp.extension().wstring();
    return utf8ToWide(CryptoEngine::toHex(rnd, sizeof(rnd))) + ext;
}

struct RuntimeSigCheck {
    bool isValid = false;
    bool invalidHash = false;
    std::string detail;
};

RuntimeSigCheck verifyEmbeddedAuthenticodeSilent(const std::filesystem::path& exePath) {
    RuntimeSigCheck res;
    WINTRUST_FILE_INFO fileData{};
    fileData.cbStruct = sizeof(fileData);
    std::wstring wPath = exePath.wstring();
    fileData.pcwszFilePath = wPath.c_str();
    GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wtData{};
    wtData.cbStruct = sizeof(wtData);
    wtData.dwUIChoice = WTD_UI_NONE;
    wtData.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtData.dwUnionChoice = WTD_CHOICE_FILE;
    wtData.pFile = &fileData;
    wtData.dwStateAction = WTD_STATEACTION_VERIFY;
    wtData.dwProvFlags = WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL;
    LONG st = WinVerifyTrust(nullptr, &policyGuid, &wtData);
    DWORD lastErr = GetLastError();
    wtData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policyGuid, &wtData);

    if (st == ERROR_SUCCESS) {
        res.isValid = true;
        res.detail = "Authenticode signature verified";
    } else if (st == TRUST_E_BAD_DIGEST || (st == TRUST_E_NOSIGNATURE && lastErr == TRUST_E_BAD_DIGEST)) {
        res.invalidHash = true;
        res.detail = "Binary modified after signing (Authenticode digest mismatch)";
    } else if (st == TRUST_E_NOSIGNATURE) {
        HCERTSTORE hStore = nullptr;
        HCRYPTMSG hMsg = nullptr;
        if (CryptQueryObject(CERT_QUERY_OBJECT_FILE, wPath.c_str(),
                             CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                             CERT_QUERY_FORMAT_FLAG_BINARY,
                             0, nullptr, nullptr, nullptr, &hStore, &hMsg, nullptr)) {
            if (hStore) CertCloseStore(hStore, 0);
            if (hMsg) CryptMsgClose(hMsg);
            res.invalidHash = true;
            res.detail = "Embedded Authenticode signature failed verification";
        } else {
            res.detail = "No Authenticode digital signature present";
        }
    } else {
        res.detail = "Authenticode trust verification failed (0x" +
                     CryptoEngine::toHex(reinterpret_cast<const uint8_t*>(&st), sizeof(st)) + ")";
    }
    return res;
}

void secureOverwriteAndDelete(const std::filesystem::path& filePath) {
    SetFileAttributesW(filePath.c_str(), FILE_ATTRIBUTE_NORMAL);
    HANDLE h = CreateFileW(filePath.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz{};
        if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0) {
            std::vector<uint8_t> zeros(static_cast<size_t>(std::min<LONGLONG>(sz.QuadPart, 1024 * 1024)), 0);
            LONGLONG rem = sz.QuadPart;
            while (rem > 0) {
                DWORD chunk = static_cast<DWORD>(std::min<LONGLONG>(rem, static_cast<LONGLONG>(zeros.size())));
                DWORD written = 0;
                if (!WriteFile(h, zeros.data(), chunk, &written, nullptr) || written == 0) break;
                rem -= written;
            }
            FlushFileBuffers(h);
        }
        CloseHandle(h);
    }
    DeleteFileW(filePath.c_str());
}

PayloadExecStatus runDllInProcess(const std::filesystem::path& dllPath, const PayloadManifestEntry& entry) {
    PayloadExecStatus st;
    st.index = entry.index;
    st.virtualName = entry.virtualName;
    st.payloadType = entry.payloadType;

    HMODULE hMod = LoadLibraryW(dllPath.c_str());
    if (!hMod) {
        st.state = "failed";
        st.errorMessage = "LoadLibraryW failed with Win32 error " + std::to_string(GetLastError());
        return st;
    }
    st.launched = true;
    st.pid = GetCurrentProcessId();

    using PluginMainFn = int(__stdcall*)(const wchar_t*);
    auto fn = reinterpret_cast<PluginMainFn>(GetProcAddress(
        hMod, entry.dllEntryPoint.empty() ? "DualPackPluginMain" : entry.dllEntryPoint.c_str()));
    if (fn) {
        std::wstring wArg = utf8ToWide(entry.arguments);
        try {
            int rc = fn(wArg.c_str());
            st.completed = true;
            st.state = "exited";
            st.exitCode = static_cast<uint32_t>(rc);
        } catch (...) {
            st.state = "failed";
            st.errorMessage = "Unhandled C++ exception inside DLL plugin entrypoint";
        }
    } else {
        st.completed = true;
        st.state = "exited";
        st.exitCode = 0;
    }

    FreeLibrary(hMod);
    return st;
}

PayloadExecStatus runKernelDriverViaScm(const std::filesystem::path& sysPath, const PayloadManifestEntry& entry) {
    PayloadExecStatus st;
    st.index = entry.index;
    st.virtualName = entry.virtualName;
    st.payloadType = entry.payloadType;

    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!hScm) {
        DWORD err = GetLastError();
        st.state = "failed";
        st.errorMessage = (err == ERROR_ACCESS_DENIED)
            ? "Administrator privileges required to open Service Control Manager for .sys driver"
            : ("OpenSCManagerW failed with Win32 error " + std::to_string(err));
        return st;
    }

    uint8_t rnd[4]{};
    CryptoEngine::randomBytes(rnd, sizeof(rnd));
    std::wstring svcName = L"DualPackDrv_" + utf8ToWide(CryptoEngine::toHex(rnd, sizeof(rnd)));

    SC_HANDLE hSvc = CreateServiceW(
        hScm, svcName.c_str(), svcName.c_str(),
        SERVICE_START | SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS,
        SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
        sysPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!hSvc) {
        DWORD err = GetLastError();
        CloseServiceHandle(hScm);
        st.state = "failed";
        st.errorMessage = "CreateServiceW(KERNEL_DRIVER) failed with Win32 error " + std::to_string(err);
        return st;
    }

    if (!StartServiceW(hSvc, 0, nullptr)) {
        DWORD err = GetLastError();
        if (err == ERROR_SERVICE_ALREADY_RUNNING) {
            st.launched = true;
            st.completed = true;
            st.state = "exited";
            st.exitCode = 0;
        } else {
            st.state = "failed";
            st.errorMessage = (err == ERROR_INVALID_IMAGE_HASH || err == ERROR_DRIVER_BLOCKED)
                ? ("Windows blocked unsigned or disallowed kernel driver (.sys) — Win32 error " + std::to_string(err))
                : ("StartServiceW failed with Win32 error " + std::to_string(err));
        }
        DeleteService(hSvc);
        CloseServiceHandle(hSvc);
        CloseServiceHandle(hScm);
        return st;
    }

    st.launched = true;
    st.completed = true;
    st.state = "exited";
    st.exitCode = 0;
    if (entry.waitForExit) {
        SERVICE_STATUS ss{};
        ControlService(hSvc, SERVICE_CONTROL_STOP, &ss);
        DeleteService(hSvc);
    }
    CloseServiceHandle(hSvc);
    CloseServiceHandle(hScm);
    return st;
}

std::filesystem::path findSystemTool(const wchar_t* relativePath) {
    wchar_t sysDir[MAX_PATH]{};
    UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n == 0) return relativePath;
    return std::filesystem::path(sysDir) / relativePath;
}

} // namespace

bool RuntimeEngine::secureCleanupDirectory(const std::filesystem::path& dir) {
    if (dir.empty()) return true;
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec)) return true;

    std::vector<std::filesystem::path> dirsToNormalize;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(dir, ec)) {
        if (entry.is_regular_file(ec)) {
            secureOverwriteAndDelete(entry.path());
        } else if (entry.is_directory(ec)) {
            dirsToNormalize.push_back(entry.path());
        }
    }
    for (const auto& sub : dirsToNormalize) {
        SetFileAttributesW(sub.c_str(), FILE_ATTRIBUTE_NORMAL);
    }
    SetFileAttributesW(dir.c_str(), FILE_ATTRIBUTE_NORMAL);
    std::filesystem::remove_all(dir, ec);
    return !std::filesystem::exists(dir, ec);
}

Json PayloadExecStatus::toJson() const {
    Json j = Json::object();
    j["index"] = static_cast<int64_t>(index);
    j["virtualName"] = virtualName;
    j["payloadType"] = payloadType;
    j["state"] = state;
    j["launched"] = launched;
    j["completed"] = completed;
    j["pid"] = static_cast<int64_t>(pid);
    j["exitCode"] = static_cast<int64_t>(exitCode);
    j["errorMessage"] = errorMessage;
    return j;
}

Json RuntimeExecutionReport::toJson() const {
    Json j = Json::object();
    j["success"] = success;
    j["integrityOk"] = integrityOk;
    j["vmVerified"] = vmVerified;
    j["cleanupCompleted"] = cleanupCompleted;
    j["vmCycles"] = static_cast<int64_t>(vmCycles);
    j["tempWorkspace"] = wideToUtf8(tempWorkspace.wstring());
    j["errorMessage"] = errorMessage;
    Json arr = Json::array();
    for (const auto& s : payloadStatuses) arr.push_back(s.toJson());
    j["payloadStatuses"] = std::move(arr);
    return j;
}

RuntimeExecutionReport RuntimeEngine::executeSelf(
    const std::filesystem::path& exePath,
    const std::string& passphrase,
    bool silentMode,
    MonitorCb monitorCb) {
    return executeBundle(exePath, passphrase, silentMode, std::move(monitorCb));
}

RuntimeExecutionReport RuntimeEngine::executeBundle(
    const std::filesystem::path& bundleExePath,
    const std::string& passphrase,
    bool silentMode,
    MonitorCb monitorCb) {
    RuntimeExecutionReport rep;
    auto fail = [&](const std::string& msg) {
        rep.success = false;
        rep.errorMessage = msg;
        if (!silentMode) {
            MessageBoxW(nullptr, utf8ToWide(msg).c_str(), L"DualPack Runtime Error", MB_OK | MB_ICONERROR);
        }
        return rep;
    };

    // 1. Validate PE headers, .dpvm container, section digests & optional Authenticode signature
    auto peReport = PeAnalyzer::analyzeFile(bundleExePath);
    if (!peReport.isValidPe) {
        return fail("Executable PE header validation failed: " + peReport.error);
    }
    if (!peReport.hasCustomVmSection) {
        return fail("Missing .dpvm container section in executable");
    }

    auto secExp = PeSectionBuilder::readCustomSection(bundleExePath, ".dpvm");
    if (!secExp) {
        return fail("Failed reading .dpvm container section: " + secExp.error);
    }

    KeyManager keyMgr;
    auto pkgExp = PackageFormat::parseAndVerifyContainer(std::move(secExp.value), keyMgr, passphrase);
    if (!pkgExp) {
        return fail("Package cryptographic verification failed: " + pkgExp.error);
    }
    const auto& pkg = pkgExp.value;

    if (pkg.protectionFlags & ProtRuntimeIntegrity) {
        if (!peReport.checkSumMatches || !peReport.sectionTableConsistent || !peReport.resourceDirectoryValid) {
            return fail("Runtime PE checksum, section table, or resource tree verification failed (binary may have been modified)");
        }
        if ((pkg.manifest.codeSectionHash64 != 0 && peReport.codeSectionHash64 != pkg.manifest.codeSectionHash64) ||
            (pkg.manifest.rsrcSectionHash64 != 0 && peReport.rsrcSectionHash64 != pkg.manifest.rsrcSectionHash64)) {
            return fail("Runtime PE .text or .rsrc section digest mismatch (executable tampered)");
        }
    }

    if (pkg.protectionFlags & ProtSignatureVerify) {
        auto sig = verifyEmbeddedAuthenticodeSilent(bundleExePath);
        if (sig.invalidHash) {
            return fail(sig.detail);
        }
        if (pkg.manifest.runtimeCheckMode >= 2 && !sig.isValid) {
            return fail("Digital signature verification policy requires a valid Authenticode signature: " + sig.detail);
        }
    }
    rep.integrityOk = true;

    // 2. Verify and execute Custom VM launch-policy bytecode
    if (pkg.protectionFlags & ProtCustomVm) {
        SecureBuffer vmKey;
        if (keyMgr.hasMasterKey()) {
            auto vk = keyMgr.deriveVmKey();
            if (!vk) return fail("VM key derivation failed: " + vk.error);
            vmKey = std::move(vk.value);
        }
        auto vmPlain = CustomVm::unsealContainer(
            pkg.vmContainer,
            vmKey.empty() ? nullptr : vmKey.data(),
            vmKey.size());
        vmKey.clear();
        if (!vmPlain) {
            return fail("Custom VM bytecode verification failed: " + vmPlain.error);
        }

        VmHostContext ctx;
        ctx.payloadCount = pkg.manifest.payloads.size();
        ctx.launchMode = static_cast<uint64_t>(pkg.manifest.launchMode);
        ctx.protectionFlags = pkg.protectionFlags;
        uint64_t tag64 = 0;
        for (int i = 0; i < 8; ++i) tag64 |= (static_cast<uint64_t>(pkg.manifestSha256[i]) << (i * 8));
        ctx.manifestTag64 = tag64;
        ctx.codeSectionHash64 = peReport.codeSectionHash64;
        ctx.rsrcSectionHash64 = peReport.rsrcSectionHash64;

        CustomVm vm(pkg.vmContainer.memoryLimitBytes, pkg.vmContainer.maxCycles);
        auto vmRes = vm.execute(vmPlain.value.data(), vmPlain.value.size(), ctx);
        vmPlain.value.clear();
        rep.vmCycles = vmRes.cyclesExecuted;
        if (!vmRes.ok || !vmRes.haltedCleanly || vmRes.registers[0] != 0 ||
            vmRes.registers[1] != ctx.launchMode || vmRes.registers[2] != ctx.protectionFlags ||
            vmRes.registers[3] != CustomVm::expectedPolicyAttestation(ctx)) {
            return fail("Custom VM policy rejected execution: " +
                        (vmRes.exceptionMessage.empty() ? std::string("Policy attestation mismatch") : vmRes.exceptionMessage));
        }
        rep.vmVerified = true;
    } else {
        rep.vmVerified = true;
    }

    // 2a. Bootstrap Webhook Delivery Engine early so launch/policy failures are reported reliably
    WebhookDeliveryEngine webhookEngine;
    std::map<std::string, std::string> whCtx = PlaceholderEngine::buildDefaultContext();
    whCtx["app_name"] = wideToUtf8(bundleExePath.filename().wstring());
    whCtx["app_version"] = std::to_string(pkg.manifest.packageVersion);
    whCtx["build_id"] = pkg.manifest.buildId;
    whCtx["preset"] = pkg.manifest.protectionPolicy.presetName;
    if (pkg.manifest.protectionPolicy.webhooks.enabled) {
        webhookEngine.configure(pkg.manifest.protectionPolicy.webhooks, whCtx);
        webhookEngine.start();
    }

    // If Kernel Protection is enabled and DualPackProtector.sys was embedded inside this bundle,
    // extract it into an isolated hidden temp directory BEFORE evaluating protection policies so
    // KernelDriverClient can load it automatically via Windows SCM (when elevated).
    std::filesystem::path embeddedDriverPath;
    size_t embeddedDriverIndex = static_cast<size_t>(-1);
    bool kernelWasConnectedBefore = KernelDriverClient::globalInstance().isConnected();
    if (pkg.manifest.protectionPolicy.kernelDriver.enabled) {
        for (size_t i = 0; i < pkg.manifest.payloads.size(); ++i) {
            if (pkg.manifest.payloads[i].extractOnly &&
                pkg.manifest.payloads[i].virtualName == "__dp_kernel_protector.sys") {
                embeddedDriverIndex = i;
                rep.tempWorkspace = createIsolatedTempWorkspace(pkg.manifest.randomizeStagingPaths);
                embeddedDriverPath = rep.tempWorkspace / L"DualPackProtector.sys";
                auto exDrv = PackageFormat::extractPayloadToFile(pkg, static_cast<uint32_t>(i), keyMgr, embeddedDriverPath);
                if (exDrv) {
                    SetFileAttributesW(embeddedDriverPath.c_str(), FILE_ATTRIBUTE_HIDDEN);
                    KernelDriverClient::globalInstance().setRuntimeDriverPathOverride(
                        wideToUtf8(embeddedDriverPath.wstring()));
                } else {
                    embeddedDriverPath.clear();
                }
                break;
            }
        }
    }

    bool startedEmbeddedDriver = false;
    auto cleanupEmbeddedDriver = [&]() {
        KernelDriverClient::globalInstance().setRuntimeDriverPathOverride({});
        if (startedEmbeddedDriver) {
            (void)KernelDriverClient::globalInstance().pollAndPublishEvents();
            (void)KernelDriverClient::globalInstance().unregisterPid(GetCurrentProcessId());
            (void)KernelDriverClient::globalInstance().stopAndUninstallService();
            startedEmbeddedDriver = false;
        }
        if (!embeddedDriverPath.empty()) {
            secureOverwriteAndDelete(embeddedDriverPath);
            embeddedDriverPath.clear();
        }
    };

    // Evaluate modular runtime protection policies
    {
        auto protRep = ProtectionOrchestrator::evaluateLive(
            pkg.manifest.protectionPolicy,
            bundleExePath,
            &pkg.manifest.protectionPolicySha256);
        startedEmbeddedDriver = (!kernelWasConnectedBefore &&
                                 !embeddedDriverPath.empty() &&
                                 KernelDriverClient::globalInstance().isConnected());
        if (!protRep.allowed) {
            cleanupEmbeddedDriver();
            if (!rep.tempWorkspace.empty()) {
                secureCleanupDirectory(rep.tempWorkspace);
            }
            std::string reason;
            for (const auto& r : protRep.blockReasons) {
                if (!reason.empty()) reason += "\n";
                reason += r;
            }
            ProtectionEvent failEv;
            failEv.eventType = "ApplicationLaunchFailed";
            failEv.module = "runtime";
            failEv.category = "launch";
            failEv.severity = "critical";
            failEv.confidence = 100;
            failEv.evidence = reason;
            failEv.policy = "enforce";
            failEv.action = "blocked";
            whCtx["failure_reason"] = reason;
            whCtx["detections"] = reason;
            if (pkg.manifest.protectionPolicy.webhooks.enabled) {
                for (const auto& ep : pkg.manifest.protectionPolicy.webhooks.endpoints) {
                    if (WebhookDeliveryEngine::shouldDeliverForEndpoint(ep, failEv)) {
                        webhookEngine.sendNow(ep, failEv, whCtx);
                    }
                }
                webhookEngine.flushAndStop(2500);
            }
            return fail("Execution blocked by protection policy:\n" + reason);
        }
    }

    // 2b. Enforce Single-Instance / Instance Limit policy
    InstancePolicyConfig instCfg;
    if (pkg.manifest.protectionPolicy.instanceControl.scope != "unlimited") {
        auto sc = instanceScopeFromName(pkg.manifest.protectionPolicy.instanceControl.scope);
        instCfg.scope = sc ? sc.value : InstanceScopeMode::PerUser;
        instCfg.maxInstances = pkg.manifest.protectionPolicy.instanceControl.maxInstances;
        instCfg.instanceIdentity = pkg.manifest.protectionPolicy.instanceControl.instanceIdentity;
        auto da = duplicateActionFromName(pkg.manifest.protectionPolicy.instanceControl.duplicateAction);
        instCfg.duplicateAction = da ? da.value : DuplicateInstanceAction::BlockNew;
        instCfg.customMessage = pkg.manifest.protectionPolicy.instanceControl.customMessage;
        instCfg.enableStaleRecovery = pkg.manifest.protectionPolicy.instanceControl.enableStaleRecovery;
    } else if (pkg.manifest.singleInstance) {
        instCfg.scope = InstanceScopeMode::PerUser;
        instCfg.instanceIdentity = pkg.manifest.mutexName;
        instCfg.duplicateAction = DuplicateInstanceAction::ExitSilently;
    }

    InstanceLease instanceLease;
    if (instCfg.scope != InstanceScopeMode::Unlimited) {
        auto acq = SingleInstanceEngine::acquire(instCfg, pkg.manifest.buildId, instanceLease);
        if (!acq.acquired) {
            ProtectionEvent dupEv;
            dupEv.eventType = "DuplicateInstance";
            dupEv.module = "instance_control";
            dupEv.category = "instance";
            dupEv.severity = "warning";
            dupEv.evidence = acq.message;
            dupEv.policy = instanceScopeName(instCfg.scope);
            dupEv.action = duplicateActionName(instCfg.duplicateAction);
            ProtectionEventBus::instance().publish(std::move(dupEv));
            if (pkg.manifest.protectionPolicy.webhooks.enabled) webhookEngine.flushAndStop(2000);
            if (acq.exitSilently) {
                rep.success = true;
                rep.cleanupCompleted = true;
                rep.errorMessage = acq.message;
                return rep;
            }
            return fail(acq.message);
        }
    }

    // 2c. Initialize Child Process Protection Registry & safe user-mode child DACL
    ChildProcessProtectionConfig effChildCfg = pkg.manifest.protectionPolicy.childProcessProtection;
    if (!effChildCfg.enabled &&
        ((pkg.protectionFlags & ProtRuntimeIntegrity) ||
         (pkg.manifest.protectionPolicy.processProtection.enabled &&
          pkg.manifest.protectionPolicy.processProtection.childProcessPolicy == "inherit"))) {
        effChildCfg.enabled = true;
    }
    ChildProcessProtectionManager::globalInstance().reset(effChildCfg, pkg.manifest.protectionPolicy.presetName);

    ChildSecurityAttributes childSecAttrs;
    if (effChildCfg.enabled || pkg.manifest.protectionPolicy.processProtection.applyRestrictedDacl) {
        childSecAttrs.initializeSafeUserMode();
    }

    RuntimeIntegrityMonitor rtIntegrityMonitor;
    rtIntegrityMonitor.start(pkg.manifest.protectionPolicy.antiDumper, pkg.manifest.protectionPolicy.integrity);

    {
        ProtectionEvent startEv;
        startEv.eventType = "ApplicationStarted";
        startEv.module = "runtime";
        startEv.category = "lifecycle";
        startEv.severity = "info";
        startEv.evidence = "Payloads verified and starting";
        startEv.policy = pkg.manifest.protectionPolicy.presetName;
        startEv.action = "allowed";
        ProtectionEventBus::instance().publish(std::move(startEv));
    }

    // 3. Prepare isolated temp workspace and extract authenticated payloads just-in-time
    if (rep.tempWorkspace.empty()) {
        rep.tempWorkspace = createIsolatedTempWorkspace(pkg.manifest.randomizeStagingPaths);
    }
    std::filesystem::path effectiveWorkingDir =
        (pkg.manifest.workingDirMode == WorkingDirMode::BundleExeDirectory && bundleExePath.has_parent_path())
            ? std::filesystem::absolute(bundleExePath).parent_path()
            : rep.tempWorkspace;

    struct ScopedEnv {
        std::vector<std::pair<std::wstring, std::pair<bool, std::wstring>>> saved;
        void setVar(const std::wstring& k, const std::wstring& v) {
            DWORD len = GetEnvironmentVariableW(k.c_str(), nullptr, 0);
            bool existed = (len > 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND);
            std::wstring prev;
            if (existed && len > 0) {
                prev.resize(len);
                GetEnvironmentVariableW(k.c_str(), prev.data(), len);
                if (!prev.empty() && prev.back() == L'\0') prev.pop_back();
            }
            saved.push_back({k, {existed, prev}});
            SetEnvironmentVariableW(k.c_str(), v.c_str());
        }
        ~ScopedEnv() {
            for (auto it = saved.rbegin(); it != saved.rend(); ++it) {
                SetEnvironmentVariableW(it->first.c_str(), it->second.second.empty() && !it->second.first ? nullptr : it->second.second.c_str());
            }
        }
    } scopedEnv;

    std::filesystem::path absBundle = std::filesystem::absolute(bundleExePath);
    scopedEnv.setVar(L"DUALPACK_EXE_PATH", absBundle.wstring());
    scopedEnv.setVar(L"DUALPACK_EXE_DIR", absBundle.parent_path().wstring());
    scopedEnv.setVar(L"DUALPACK_TEMP_DIR", rep.tempWorkspace.wstring());
    for (const auto& [ek, ev] : pkg.manifest.customEnvVars) {
        if (!ek.empty()) scopedEnv.setVar(utf8ToWide(ek), utf8ToWide(ev));
    }

    std::vector<std::filesystem::path> extractedPaths(pkg.manifest.payloads.size());
    std::vector<std::filesystem::path> extraCleanupFiles;

    // Stage 2 independent pre-decryption integrity & anti-debugger gate (defeats single-branch NOP bypass)
    {
        const auto& pol = pkg.manifest.protectionPolicy;
        if (pol.antiDumper.enabled &&
            (pol.antiDumper.policy == PolicyAction::Enforce || pol.antiDumper.policy == PolicyAction::Terminate)) {
            auto dvm2 = MemoryIntegrity::verifyDiskVsMemoryExecutableSections();
            if (dvm2.verified && !dvm2.matched) {
                cleanupEmbeddedDriver();
                secureCleanupDirectory(rep.tempWorkspace);
                return fail("Pre-decryption memory integrity check failed: " + dvm2.detail);
            }
        }
        if (pol.antiDebugger.enabled &&
            (pol.antiDebugger.policy == PolicyAction::Enforce || pol.antiDebugger.policy == PolicyAction::Terminate)) {
            auto dbg2 = DebuggerAssessment::evaluateLive(pol.antiDebugger);
            if (dbg2.blocked) {
                cleanupEmbeddedDriver();
                secureCleanupDirectory(rep.tempWorkspace);
                return fail("Pre-decryption debugger check failed: " + dbg2.summary);
            }
        }
    }

    for (size_t i = 0; i < pkg.manifest.payloads.size(); ++i) {
        if (i == embeddedDriverIndex && !embeddedDriverPath.empty()) {
            extractedPaths[i] = embeddedDriverPath;
            continue;
        }
        const auto& entry = pkg.manifest.payloads[i];
        std::filesystem::path targetDir = effectiveWorkingDir;
        std::wstring fileNameToWrite = utf8ToWide(entry.virtualName);
        if (!entry.extractOnly) {
            if (pkg.manifest.randomizeStagingPaths) {
                targetDir = rep.tempWorkspace / generateUuidName();
                std::error_code dec;
                std::filesystem::create_directories(targetDir, dec);
                if (!dec) {
                    SetFileAttributesW(targetDir.c_str(), FILE_ATTRIBUTE_HIDDEN);
                }
                fileNameToWrite = buildRandomFilenameWithExt(entry.virtualName);
            } else {
                targetDir = rep.tempWorkspace;
            }
        }
        auto safePathExp = resolveSafeChildPath(targetDir, fileNameToWrite);
        if (!safePathExp) {
            secureCleanupDirectory(rep.tempWorkspace);
            return fail("Unsafe payload filename rejected: " + safePathExp.error);
        }
        bool existedBefore = std::filesystem::exists(safePathExp.value);
        auto exRes = PackageFormat::extractPayloadToFile(pkg, static_cast<uint32_t>(i), keyMgr, safePathExp.value);
        if (!exRes) {
            secureCleanupDirectory(rep.tempWorkspace);
            return fail("Failed extracting payload '" + entry.virtualName + "': " + exRes.message);
        }
        if (!entry.extractOnly && pkg.manifest.randomizeStagingPaths) {
            SetFileAttributesW(safePathExp.value.c_str(), FILE_ATTRIBUTE_HIDDEN);
        }
        extractedPaths[i] = safePathExp.value;
        if (entry.extractOnly && targetDir != rep.tempWorkspace && !existedBefore) {
            extraCleanupFiles.push_back(safePathExp.value);
        }
    }
    // Master key no longer needed after extraction
    keyMgr.clear();

    // 4. Determine execution order & launch payloads natively via Windows OS loader
    std::vector<size_t> order;
    for (size_t i = 0; i < pkg.manifest.payloads.size(); ++i) {
        if (!pkg.manifest.payloads[i].extractOnly) order.push_back(i);
    }
    if (pkg.manifest.launchMode == LaunchMode::SequentialBA && order.size() >= 2) {
        std::swap(order[0], order[1]);
    }

    rep.payloadStatuses.resize(pkg.manifest.payloads.size());
    for (size_t i = 0; i < pkg.manifest.payloads.size(); ++i) {
        rep.payloadStatuses[i].index = pkg.manifest.payloads[i].index;
        rep.payloadStatuses[i].virtualName = pkg.manifest.payloads[i].virtualName;
        rep.payloadStatuses[i].payloadType = pkg.manifest.payloads[i].payloadType;
        if (pkg.manifest.payloads[i].extractOnly) {
            rep.payloadStatuses[i].state = "extracted";
            rep.payloadStatuses[i].launched = true;
            rep.payloadStatuses[i].completed = true;
        } else {
            rep.payloadStatuses[i].state = "starting";
        }
    }
    if (monitorCb) monitorCb(rep.payloadStatuses);
    ProcessManager procMgr;
    auto* childSaPtr = static_cast<SECURITY_ATTRIBUTES*>(childSecAttrs.securityAttributesPtr());

    auto launchOneAsync = [&](size_t idx, HANDLE& outProcHandle, DWORD& outPid) -> PayloadExecStatus {
        const auto& entry = pkg.manifest.payloads[idx];
        const auto& path = extractedPaths[idx];
        PayloadExecStatus st;
        st.index = entry.index;
        st.virtualName = entry.virtualName;
        st.payloadType = entry.payloadType;
        outProcHandle = nullptr;
        outPid = 0;

        auto onBeforeResume = [&](HANDLE hChild, DWORD childPid) {
            ChildProcessProtectionManager::globalInstance().registerChild(idx, entry.virtualName, hChild, childPid, path);
            if (KernelDriverClient::globalInstance().isConnected()) {
                FILETIME ct{}, et{}, kt{}, ut{};
                uint64_t childCt = 0;
                if (GetProcessTimes(hChild, &ct, &et, &kt, &ut)) {
                    childCt = (static_cast<uint64_t>(ct.dwHighDateTime) << 32) | ct.dwLowDateTime;
                }
                (void)KernelDriverClient::globalInstance().registerPid(childPid, childCt, DP_KROLE_CHILD);
            }
        };

        // Stage 3 independent pre-launch .text integrity gate
        if (pkg.manifest.protectionPolicy.antiDumper.enabled &&
            (pkg.manifest.protectionPolicy.antiDumper.policy == PolicyAction::Enforce ||
             pkg.manifest.protectionPolicy.antiDumper.policy == PolicyAction::Terminate)) {
            auto dvm3 = MemoryIntegrity::verifyDiskVsMemoryExecutableSections();
            if (dvm3.verified && !dvm3.matched) {
                st.state = "blocked";
                st.errorMessage = "Pre-launch memory integrity check failed: " + dvm3.detail;
                return st;
            }
        }

        if (entry.payloadType == "dll") {
            return runDllInProcess(path, entry);
        }
        if (entry.payloadType == "sys") {
            return runKernelDriverViaScm(path, entry);
        }
        if (entry.payloadType == "exe") {
            // Avoid Windows Terminal ConPTY 0x800700e8 pipe race on short-lived console EXEs while keeping GUI EXEs visible.
            auto exePe = PeAnalyzer::analyzeFile(path);
            bool isConsoleSubsystem = !exePe.isValidPe || (exePe.subsystem != "Windows GUI");
            auto hExp = procMgr.startProcess(
                path, utf8ToWide(entry.arguments), effectiveWorkingDir, isConsoleSubsystem, outPid, 2000, childSaPtr, onBeforeResume);
            if (!hExp) {
                st.state = "failed";
                st.errorMessage = hExp.error;
                ChildProcessProtectionManager::globalInstance().recordLaunchFailure(idx, entry.virtualName, st.errorMessage);
                return st;
            }
            st.launched = true;
            st.state = "running";
            st.pid = outPid;
            outProcHandle = hExp.value;
            return st;
        }
        if (entry.payloadType == "bat" || entry.payloadType == "cmd") {
            std::wstring cmdExe = findSystemTool(L"cmd.exe").wstring();
            std::wstring args = L"/c \"" + path.wstring() + L"\"";
            if (!entry.arguments.empty()) args += L" " + utf8ToWide(entry.arguments);
            auto hExp = procMgr.startProcess(cmdExe, args, effectiveWorkingDir, true, outPid, 2000, childSaPtr, onBeforeResume);
            if (!hExp) {
                st.state = "failed";
                st.errorMessage = hExp.error;
                ChildProcessProtectionManager::globalInstance().recordLaunchFailure(idx, entry.virtualName, st.errorMessage);
                return st;
            }
            st.launched = true;
            st.state = "running";
            st.pid = outPid;
            outProcHandle = hExp.value;
            return st;
        }
        if (entry.payloadType == "ps1") {
            std::wstring psExe = findSystemTool(L"WindowsPowerShell\\v1.0\\powershell.exe").wstring();
            std::wstring args = L"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + path.wstring() + L"\"";
            if (!entry.arguments.empty()) args += L" " + utf8ToWide(entry.arguments);
            auto hExp = procMgr.startProcess(psExe, args, effectiveWorkingDir, true, outPid, 2000, childSaPtr, onBeforeResume);
            if (!hExp) {
                st.state = "failed";
                st.errorMessage = hExp.error;
                ChildProcessProtectionManager::globalInstance().recordLaunchFailure(idx, entry.virtualName, st.errorMessage);
                return st;
            }
            st.launched = true;
            st.state = "running";
            st.pid = outPid;
            outProcHandle = hExp.value;
            return st;
        }
        if (entry.payloadType == "vbs") {
            std::wstring cscriptExe = findSystemTool(L"cscript.exe").wstring();
            std::wstring args = L"//nologo //B \"" + path.wstring() + L"\"";
            if (!entry.arguments.empty()) args += L" " + utf8ToWide(entry.arguments);
            auto hExp = procMgr.startProcess(cscriptExe, args, effectiveWorkingDir, true, outPid, 2000, childSaPtr, onBeforeResume);
            if (!hExp) {
                st.state = "failed";
                st.errorMessage = hExp.error;
                ChildProcessProtectionManager::globalInstance().recordLaunchFailure(idx, entry.virtualName, st.errorMessage);
                return st;
            }
            st.launched = true;
            st.state = "running";
            st.pid = outPid;
            outProcHandle = hExp.value;
            return st;
        }

        // Custom user-defined file type -> ShellExecuteExW
        SHELLEXECUTEINFOW sei{};
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
        std::wstring wPath = path.wstring();
        std::wstring wArgs = utf8ToWide(entry.arguments);
        std::wstring wWd = effectiveWorkingDir.wstring();
        sei.lpFile = wPath.c_str();
        sei.lpParameters = wArgs.empty() ? nullptr : wArgs.c_str();
        sei.lpDirectory = wWd.c_str();
        sei.nShow = SW_SHOWNORMAL;
        if (!ShellExecuteExW(&sei)) {
            st.state = "failed";
            st.errorMessage = "ShellExecuteExW failed with Win32 error " + std::to_string(GetLastError());
            ChildProcessProtectionManager::globalInstance().recordLaunchFailure(idx, entry.virtualName, st.errorMessage);
            return st;
        }
        st.launched = true;
        st.state = "running";
        if (sei.hProcess) {
            outPid = GetProcessId(sei.hProcess);
            st.pid = outPid;
            outProcHandle = sei.hProcess;
            ChildProcessProtectionManager::globalInstance().registerChild(idx, entry.virtualName, sei.hProcess, outPid, path);
        } else {
            st.completed = true;
            st.state = "exited";
        }
        return st;
    };

    if (pkg.manifest.launchMode == LaunchMode::Simultaneous) {
        std::vector<std::pair<HANDLE, DWORD>> activeProcs;
        std::vector<size_t> activeIndices;
        std::vector<std::thread> dllThreads;
        std::mutex statusMu;

        for (size_t idx : order) {
            if (pkg.manifest.payloads[idx].payloadType == "dll") {
                dllThreads.emplace_back([&, idx]() {
                    HANDLE dummyH = nullptr;
                    DWORD dummyPid = 0;
                    auto st = launchOneAsync(idx, dummyH, dummyPid);
                    std::lock_guard<std::mutex> lk(statusMu);
                    rep.payloadStatuses[idx] = std::move(st);
                });
            } else {
                HANDLE hProc = nullptr;
                DWORD pid = 0;
                auto st = launchOneAsync(idx, hProc, pid);
                rep.payloadStatuses[idx] = st;
                if (hProc) {
                    activeProcs.emplace_back(hProc, pid);
                    activeIndices.push_back(idx);
                }
            }
        }

        if (monitorCb) monitorCb(rep.payloadStatuses);

        if (!activeProcs.empty()) {
            // Wait dynamically so each finished child's temporary file is shredded immediately
            // rather than waiting for long-running sibling GUI apps to exit.
            std::vector<HANDLE> remainingHandles;
            std::vector<size_t> remainingIndices;
            std::vector<DWORD> remainingPids;
            for (size_t k = 0; k < activeProcs.size(); ++k) {
                remainingHandles.push_back(activeProcs[k].first);
                remainingPids.push_back(activeProcs[k].second);
                remainingIndices.push_back(activeIndices[k]);
            }
            while (!remainingHandles.empty()) {
                DWORD count = static_cast<DWORD>(std::min<size_t>(remainingHandles.size(), MAXIMUM_WAIT_OBJECTS));
                DWORD wr = WaitForMultipleObjects(count, remainingHandles.data(), FALSE, INFINITE);
                if (wr >= WAIT_OBJECT_0 && wr < WAIT_OBJECT_0 + count) {
                    size_t pos = static_cast<size_t>(wr - WAIT_OBJECT_0);
                    size_t idx = remainingIndices[pos];
                    DWORD exitCode = 0;
                    GetExitCodeProcess(remainingHandles[pos], &exitCode);
                    ChildProcessProtectionManager::globalInstance().recordChildExit(idx, exitCode, true);
                    if (KernelDriverClient::globalInstance().isConnected()) {
                        (void)KernelDriverClient::globalInstance().unregisterPid(remainingPids[pos]);
                        (void)KernelDriverClient::globalInstance().pollAndPublishEvents();
                    }
                    rep.payloadStatuses[idx].completed = true;
                    rep.payloadStatuses[idx].exitCode = exitCode;
                    rep.payloadStatuses[idx].state = "exited";
                    if (pkg.protectionFlags & ProtAutomaticCleanup) {
                        secureOverwriteAndDelete(extractedPaths[idx]);
                    }
                    remainingHandles.erase(remainingHandles.begin() + static_cast<ptrdiff_t>(pos));
                    remainingPids.erase(remainingPids.begin() + static_cast<ptrdiff_t>(pos));
                    remainingIndices.erase(remainingIndices.begin() + static_cast<ptrdiff_t>(pos));
                    if (monitorCb) monitorCb(rep.payloadStatuses);
                } else {
                    break;
                }
            }
        }
        for (auto& t : dllThreads) t.join();
        if (monitorCb) monitorCb(rep.payloadStatuses);
    } else {
        for (size_t idx : order) {
            HANDLE hProc = nullptr;
            DWORD pid = 0;
            auto st = launchOneAsync(idx, hProc, pid);
            rep.payloadStatuses[idx] = st;
            if (monitorCb) monitorCb(rep.payloadStatuses);
            if (hProc) {
                auto lr = ProcessManager::waitForProcess(hProc, pid);
                ChildProcessProtectionManager::globalInstance().recordChildExit(idx, lr.exitCode, true);
                rep.payloadStatuses[idx].completed = lr.exited;
                rep.payloadStatuses[idx].exitCode = lr.exitCode;
                rep.payloadStatuses[idx].state = lr.state;
                if (!lr.errorMessage.empty()) rep.payloadStatuses[idx].errorMessage = lr.errorMessage;
                if (pkg.protectionFlags & ProtAutomaticCleanup) {
                    secureOverwriteAndDelete(extractedPaths[idx]);
                }
                if (monitorCb) monitorCb(rep.payloadStatuses);
            }
        }
    }

    // 5. Stop embedded kernel driver (if started by this session) & cleanup temporary workspace
    cleanupEmbeddedDriver();
    if (pkg.protectionFlags & ProtAutomaticCleanup) {
        for (const auto& ef : extraCleanupFiles) {
            secureOverwriteAndDelete(ef);
        }
        rep.cleanupCompleted = secureCleanupDirectory(rep.tempWorkspace);
    }

    bool anyLaunchFailed = false;
    std::string combinedErr;
    for (const auto& ps : rep.payloadStatuses) {
        if (!ps.launched) {
            anyLaunchFailed = true;
            if (!combinedErr.empty()) combinedErr += "\n";
            combinedErr += "Payload '" + ps.virtualName + "': " + ps.errorMessage;
        }
    }

    rtIntegrityMonitor.stop();
    if (pkg.manifest.protectionPolicy.webhooks.enabled) {
        ProtectionEvent termEv;
        termEv.eventType = "ApplicationTerminated";
        termEv.module = "runtime";
        termEv.category = "lifecycle";
        termEv.severity = "info";
        termEv.evidence = anyLaunchFailed ? combinedErr : "All payloads exited cleanly";
        termEv.action = anyLaunchFailed ? "failed" : "completed";
        ProtectionEventBus::instance().publish(std::move(termEv));
        webhookEngine.flushAndStop(2500);
    }

    if (anyLaunchFailed) {
        return fail("One or more payloads failed to start:\n" + combinedErr);
    }

    rep.success = true;
    return rep;
}

} // namespace dp
