#include "protection/PlatformSecurity.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <winternl.h>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>

namespace dp {

namespace {

bool readRegDword(HKEY root, const wchar_t* subKey, const wchar_t* valueName, DWORD& outVal) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD cb = sizeof(DWORD);
    bool ok = (RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(&outVal), &cb) == ERROR_SUCCESS &&
               type == REG_DWORD);
    RegCloseKey(hKey);
    return ok;
}

std::string readRegStr(HKEY root, const wchar_t* subKey, const wchar_t* valueName) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return {};
    }
    wchar_t buf[256]{};
    DWORD cb = sizeof(buf) - sizeof(wchar_t);
    DWORD type = 0;
    std::string out;
    if (RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ)) {
        out = wideToUtf8(buf);
    }
    RegCloseKey(hKey);
    return out;
}

struct SystemCodeIntegrityInfo {
    ULONG Length;
    ULONG CodeIntegrityOptions;
};

bool queryCodeIntegrityOptions(ULONG& outOpts) {
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (!hNt) return false;
    using NtQuerySysInfoFn = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
    auto fn = reinterpret_cast<NtQuerySysInfoFn>(GetProcAddress(hNt, "NtQuerySystemInformation"));
    if (!fn) return false;

    SystemCodeIntegrityInfo info{};
    info.Length = sizeof(info);
    ULONG retLen = 0;
    constexpr ULONG kSystemCodeIntegrityInformation = 103;
    NTSTATUS st = fn(kSystemCodeIntegrityInformation, &info, sizeof(info), &retLen);
    if (st >= 0) {
        outOpts = info.CodeIntegrityOptions;
        return true;
    }
    return false;
}

struct TpmDeviceInfoRaw {
    UINT32 structVersion;
    UINT32 tpmVersion;
    UINT32 tpmInterfaceType;
    UINT32 tpmImpRevision;
};

bool queryTbsDeviceInfo(TpmDeviceInfoRaw& outInfo) {
    HMODULE hTbs = LoadLibraryW(L"tbs.dll");
    if (!hTbs) return false;
    using TbsiGetDeviceInfoFn = UINT32(WINAPI*)(UINT32, PVOID);
    auto fn = reinterpret_cast<TbsiGetDeviceInfoFn>(GetProcAddress(hTbs, "Tbsi_GetDeviceInfo"));
    bool ok = false;
    if (fn) {
        outInfo = {};
        ok = (fn(sizeof(outInfo), &outInfo) == 0);
    }
    FreeLibrary(hTbs);
    return ok;
}

bool hasAcpiTable(DWORD tableSig) {
    UINT sz = GetSystemFirmwareTable('ACPI', tableSig, nullptr, 0);
    return sz > 0;
}

std::string toLowerCopy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

} // namespace

Json PlatformFeatureState::toJson() const {
    Json j = Json::object();
    j["feature"] = feature;
    j["supported"] = supported;
    j["enabled"] = enabled;
    j["verified"] = verified;
    j["detectionStatus"] = detectionStatus;
    j["verificationStatus"] = verificationStatus;
    j["compatibilityInfo"] = compatibilityInfo;
    j["detail"] = detail;
    return j;
}

PlatformSecuritySnapshot PlatformSecurity::collectLiveSnapshot() {
    PlatformSecuritySnapshot snap;

    // 1. Secure Boot (UEFI registry state)
    snap.secureBoot.feature = "secure_boot";
    snap.secureBoot.compatibilityInfo = "Requires UEFI firmware with Secure Boot enabled";
    DWORD sbVal = 0;
    if (readRegDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", L"UEFISecureBootEnabled", sbVal)) {
        snap.secureBoot.supported = true;
        snap.secureBoot.enabled = (sbVal == 1);
        snap.secureBoot.verified = snap.secureBoot.enabled;
        snap.secureBoot.detectionStatus = snap.secureBoot.enabled ? "detected" : "not_detected";
        snap.secureBoot.verificationStatus = snap.secureBoot.verified ? "verified" : "unverified";
        snap.secureBoot.detail = snap.secureBoot.enabled ? "UEFISecureBootEnabled=1" : "UEFISecureBootEnabled=0";
    } else {
        snap.secureBoot.detectionStatus = "unavailable";
        snap.secureBoot.verificationStatus = "not_applicable";
        snap.secureBoot.detail = "SecureBoot\\State registry key absent (legacy BIOS or unsupported firmware)";
    }

    // 2. VBS (Virtualization-Based Security)
    snap.vbs.feature = "vbs";
    snap.vbs.compatibilityInfo = "Requires hardware virtualization (VT-x/AMD-V) and Windows 10/11";
    DWORD vbsEnable = 0;
    bool hasVbsKey = readRegDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", L"EnableVirtualizationBasedSecurity", vbsEnable);
    ULONG ciOpts = 0;
    bool ciOk = queryCodeIntegrityOptions(ciOpts);
    constexpr ULONG kHvciKmciEnabled = 0x00000400UL;
    bool hvciRuntimeActive = ciOk && ((ciOpts & kHvciKmciEnabled) != 0);

    snap.vbs.supported = hasVbsKey || ciOk;
    snap.vbs.enabled = (hasVbsKey && vbsEnable == 1) || hvciRuntimeActive;
    snap.vbs.verified = hvciRuntimeActive || (hasVbsKey && vbsEnable == 1);
    snap.vbs.detectionStatus = snap.vbs.enabled ? "detected" : "not_detected";
    snap.vbs.verificationStatus = snap.vbs.verified ? "verified" : "unverified";
    snap.vbs.detail = "EnableVirtualizationBasedSecurity=" + std::to_string(hasVbsKey ? vbsEnable : 0) +
                      ", hvciRuntimeBit=" + (hvciRuntimeActive ? "1" : "0");

    // 3. HVCI & Memory Integrity (distinct config + kernel runtime verification)
    DWORD hvciCfg = 0;
    bool hasHvciKey = readRegDword(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
        L"Enabled",
        hvciCfg);

    snap.hvci.feature = "hvci";
    snap.hvci.compatibilityInfo = "Requires VBS and compatible HVCI-clean kernel drivers";
    snap.hvci.supported = ciOk || hasHvciKey;
    snap.hvci.enabled = hvciRuntimeActive || (hasHvciKey && hvciCfg == 1);
    snap.hvci.verified = hvciRuntimeActive;
    snap.hvci.detectionStatus = snap.hvci.enabled ? "detected" : "not_detected";
    snap.hvci.verificationStatus = snap.hvci.verified ? "verified" : (snap.hvci.enabled ? "unverified" : "failed");
    snap.hvci.detail = std::string("CodeIntegrityOptions.HVCI_KMCI=") + (hvciRuntimeActive ? "1" : "0") +
                       ", RegistryEnabled=" + std::to_string(hasHvciKey ? hvciCfg : 0);

    snap.memoryIntegrity = snap.hvci;
    snap.memoryIntegrity.feature = "memory_integrity";
    snap.memoryIntegrity.compatibilityInfo = "Windows Security Core Isolation -> Memory Integrity (HVCI)";

    // 4. TPM 2.0 vs fTPM (explicitly separated!)
    snap.tpm20.feature = "tpm20";
    snap.tpm20.compatibilityInfo = "Requires TPM 2.0 device accessible via Windows TPM Base Services (tbs.dll)";
    snap.ftpm.feature = "ftpm";
    snap.ftpm.compatibilityInfo = "Requires Firmware TPM (AMD PSP fTPM / Intel PTT CRB interface) rather than discrete SPI/LPC dTPM";

    TpmDeviceInfoRaw tpmInfo{};
    if (queryTbsDeviceInfo(tpmInfo)) {
        // TPM_VERSION_20 == 2, TPM_IFTYPE_CRB == 4 (typical for fTPM / PTT), TPM_IFTYPE_1 == 1 (FIFO/dTPM), TPM_IFTYPE_TRUSTZONE == 2
        bool is20 = (tpmInfo.tpmVersion == 2);
        snap.tpm20.supported = true;
        snap.tpm20.enabled = is20;
        snap.tpm20.verified = is20;
        snap.tpm20.detectionStatus = is20 ? "detected" : "not_detected";
        snap.tpm20.verificationStatus = is20 ? "verified" : "failed";
        snap.tpm20.detail = "tpmVersion=" + std::to_string(tpmInfo.tpmVersion) +
                            ", interfaceType=" + std::to_string(tpmInfo.tpmInterfaceType) +
                            ", impRev=" + std::to_string(tpmInfo.tpmImpRevision);

        std::string cpuVendor = toLowerCopy(readRegStr(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"VendorIdentifier"));
        bool crbOrFirmwareIf = (tpmInfo.tpmInterfaceType == 4 || tpmInfo.tpmInterfaceType == 2 || tpmInfo.tpmInterfaceType == 5);
        snap.ftpm.supported = is20;
        snap.ftpm.enabled = is20 && crbOrFirmwareIf;
        snap.ftpm.verified = is20 && crbOrFirmwareIf;
        snap.ftpm.detectionStatus = snap.ftpm.enabled ? "detected" : "not_detected";
        snap.ftpm.verificationStatus = snap.ftpm.verified ? "verified" : "unverified";
        snap.ftpm.detail = "tpmVersion=" + std::to_string(tpmInfo.tpmVersion) +
                           ", interfaceType=" + std::to_string(tpmInfo.tpmInterfaceType) +
                           (crbOrFirmwareIf ? " (CRB/Firmware TPM interface)" : " (FIFO/Discrete or non-CRB interface)") +
                           ", cpu=" + cpuVendor;
    } else {
        snap.tpm20.detectionStatus = "unavailable";
        snap.tpm20.verificationStatus = "failed";
        snap.tpm20.detail = "Tbsi_GetDeviceInfo reported no active TPM device";

        snap.ftpm.detectionStatus = "unavailable";
        snap.ftpm.verificationStatus = "failed";
        snap.ftpm.detail = "No TPM device available via TBS to classify as fTPM";
    }

    // 5. IOMMU (ACPI DMAR for Intel VT-d / IVRS for AMD-Vi)
    snap.iommu.feature = "iommu";
    snap.iommu.compatibilityInfo = "Requires Intel VT-d (ACPI DMAR) or AMD-Vi (ACPI IVRS) enabled in firmware";
    // Little-endian signatures for 'DMAR' (0x52414D44) and 'IVRS' (0x53525649)
    bool hasDmar = hasAcpiTable(0x52414D44UL);
    bool hasIvrs = hasAcpiTable(0x53525649UL);
    DWORD dmaGuard = 0;
    bool hasDmaPolicy = readRegDword(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Policies\\Microsoft\\Windows\\DeviceGuard",
        L"ConfigureSystemGuardLaunch",
        dmaGuard);
    snap.iommu.supported = hasDmar || hasIvrs;
    snap.iommu.enabled = hasDmar || hasIvrs;
    snap.iommu.verified = hasDmar || hasIvrs;
    snap.iommu.detectionStatus = snap.iommu.enabled ? "detected" : "not_detected";
    snap.iommu.verificationStatus = snap.iommu.verified ? "verified" : "unverified";
    snap.iommu.detail = std::string("ACPI_DMAR=") + (hasDmar ? "1" : "0") +
                        ", ACPI_IVRS=" + (hasIvrs ? "1" : "0") +
                        ", dmaGuardKey=" + (hasDmaPolicy ? std::to_string(dmaGuard) : "unset");

    return snap;
}

ModuleAssessmentResult PlatformSecurity::evaluate(const PlatformSecurityConfig& cfg, const PlatformSecuritySnapshot& snap) {
    ModuleAssessmentResult res;
    res.module = "platform_requirements";
    res.enabled = cfg.anyEnabled();
    res.policy = "configurable";

    if (!res.enabled) {
        res.summary = "No platform security requirements enabled";
        return res;
    }

    auto evalOne = [&](const PlatformRequirementSpec& spec, const PlatformFeatureState& st) {
        if (!spec.enabled) return;
        AssessmentFinding f;
        f.id = "PLAT-" + st.feature;
        f.module = "platform_requirements";
        f.name = st.feature + (spec.required ? " (Required)" : " (Optional)");
        bool ok = st.enabled && st.verified;
        f.triggered = !ok;
        f.confidence = ok ? 100 : (st.supported ? 70 : 100);
        f.severity = ok ? "info" : (spec.required ? "definitive" : "suspicious");
        f.evidence = "supported=" + std::string(st.supported ? "true" : "false") +
                     ", enabled=" + std::string(st.enabled ? "true" : "false") +
                     ", verified=" + std::string(st.verified ? "true" : "false") +
                     ", detail=" + st.detail;
        f.explanation = ok
            ? (st.feature + " is enabled and verified (" + st.compatibilityInfo + ")")
            : (st.feature + " is not verified (" + st.detectionStatus + "/" + st.verificationStatus + "). " + st.compatibilityInfo);
        if (!ok && spec.required) {
            res.passed = false;
            res.blocked = true;
        }
        res.findings.push_back(std::move(f));
    };

    evalOne(cfg.hvci, snap.hvci);
    evalOne(cfg.tpm20, snap.tpm20);
    evalOne(cfg.ftpm, snap.ftpm);
    evalOne(cfg.secureBoot, snap.secureBoot);
    evalOne(cfg.iommu, snap.iommu);
    evalOne(cfg.vbs, snap.vbs);
    evalOne(cfg.memoryIntegrity, snap.memoryIntegrity);

    size_t failedReq = 0, failedOpt = 0;
    for (const auto& f : res.findings) {
        if (f.triggered) {
            if (f.severity == "definitive") ++failedReq;
            else ++failedOpt;
        }
    }
    res.confidenceScore = res.blocked ? 100 : (failedOpt > 0 ? 40 : 0);
    res.summary = res.blocked
        ? ("Required platform security checks failed (" + std::to_string(failedReq) + " required failed, " + std::to_string(failedOpt) + " optional unmet)")
        : ("Platform security requirements satisfied (" + std::to_string(res.findings.size()) + " checked, " + std::to_string(failedOpt) + " optional unmet)");
    return res;
}

} // namespace dp
