#include "protection/EnvironmentAssessment.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <intrin.h>
#include <algorithm>
#include <cctype>
#include <cstring>

namespace dp {

namespace {

std::string toLowerAscii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool containsAnyInsensitive(const std::string& haystack, const std::vector<std::string>& needles) {
    std::string low = toLowerAscii(haystack);
    for (const auto& n : needles) {
        if (low.find(toLowerAscii(n)) != std::string::npos) return true;
    }
    return false;
}

std::string readRegString(HKEY root, const wchar_t* subKey, const wchar_t* valueName) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return {};
    }
    wchar_t buf[512]{};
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

bool deviceExists(const wchar_t* path) {
    DWORD attrs = GetFileAttributesW(path);
    return attrs != INVALID_FILE_ATTRIBUTES;
}

} // namespace

EnvironmentSnapshot EnvironmentAssessment::collectLiveSnapshot() {
    EnvironmentSnapshot snap;

    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    snap.logicalCores = si.dwNumberOfProcessors;

    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        snap.totalRamMb = ms.ullTotalPhys / (1024ULL * 1024ULL);
    }

    wchar_t sysDir[MAX_PATH]{};
    if (GetSystemDirectoryW(sysDir, MAX_PATH) >= 3) {
        std::wstring root(sysDir, 3);
        ULARGE_INTEGER totalBytes{};
        if (GetDiskFreeSpaceExW(root.c_str(), nullptr, &totalBytes, nullptr)) {
            snap.systemDiskGb = totalBytes.QuadPart / (1024ULL * 1024ULL * 1024ULL);
        }
    }

    snap.uptimeSeconds = GetTickCount64() / 1000ULL;
    snap.screenWidth = GetSystemMetrics(SM_CXSCREEN);
    snap.screenHeight = GetSystemMetrics(SM_CYSCREEN);

    int regs[4]{};
    __cpuid(regs, 1);
    snap.hypervisorPresentBit = ((static_cast<uint32_t>(regs[2]) >> 31) & 1U) != 0;
    if (snap.hypervisorPresentBit) {
        int hvRegs[4]{};
        __cpuid(hvRegs, 0x40000000);
        char vendor[13]{};
        std::memcpy(vendor + 0, &hvRegs[1], 4);
        std::memcpy(vendor + 4, &hvRegs[2], 4);
        std::memcpy(vendor + 8, &hvRegs[3], 4);
        vendor[12] = '\0';
        snap.hypervisorVendor = vendor;
    }

    const wchar_t* biosKey = L"HARDWARE\\DESCRIPTION\\System\\BIOS";
    snap.biosVendor = readRegString(HKEY_LOCAL_MACHINE, biosKey, L"BIOSVendor");
    snap.systemManufacturer = readRegString(HKEY_LOCAL_MACHINE, biosKey, L"SystemManufacturer");
    snap.systemProductName = readRegString(HKEY_LOCAL_MACHINE, biosKey, L"SystemProductName");

    wchar_t userBuf[256]{};
    DWORD userLen = static_cast<DWORD>(std::size(userBuf));
    if (GetUserNameW(userBuf, &userLen) && userLen > 0) {
        snap.currentUsername = wideToUtf8(userBuf);
    }

    const wchar_t* vmDevices[] = {
        L"\\\\.\\VBoxMiniRdrDN",
        L"\\\\.\\VBoxGuest",
        L"\\\\.\\HGFS",
        L"\\\\.\\vmci"
    };
    for (const wchar_t* dev : vmDevices) {
        if (deviceExists(dev)) {
            snap.detectedVmDevices.push_back(wideToUtf8(dev));
        }
    }

    return snap;
}

ModuleAssessmentResult EnvironmentAssessment::evaluate(const AntiSandboxConfig& cfg, const EnvironmentSnapshot& snap) {
    ModuleAssessmentResult res;
    res.module = "anti_sandbox";
    res.enabled = cfg.enabled;
    res.policy = policyActionName(cfg.policy);

    if (!cfg.enabled) {
        res.summary = "Anti-sandbox assessment disabled by configuration";
        return res;
    }

    uint32_t score = 0;
    uint32_t independentSignals = 0;

    if (cfg.checkHardwareConsistency) {
        // 1. CPU & RAM resource profile
        bool lowCpu = (snap.logicalCores > 0 && snap.logicalCores < 2);
        bool lowRam = (snap.totalRamMb > 0 && snap.totalRamMb < 2048);
        bool lowDisk = (snap.systemDiskGb > 0 && snap.systemDiskGb < 40);
        uint32_t hwWeight = (lowCpu ? 20u : 0u) + (lowRam ? 25u : 0u) + (lowDisk ? 20u : 0u);
        AssessmentFinding f;
        f.id = "ENV-HW-001";
        f.module = "anti_sandbox";
        f.name = "Hardware capability consistency";
        f.triggered = (hwWeight > 0);
        f.confidence = hwWeight;
        f.severity = hwWeight >= 40 ? "suspicious" : "info";
        f.evidence = "cores=" + std::to_string(snap.logicalCores) +
                     ", ramMB=" + std::to_string(snap.totalRamMb) +
                     ", diskGB=" + std::to_string(snap.systemDiskGb);
        f.explanation = f.triggered
            ? "Hardware capacity is unusually constrained for a standard desktop workstation"
            : "Hardware capacity is consistent with a normal desktop environment";
        if (f.triggered) {
            score += hwWeight;
            ++independentSignals;
        }
        res.findings.push_back(std::move(f));

        // 2. Display & uptime heuristic (low-weight signal only)
        bool tinyDisplay = (snap.screenWidth > 0 && snap.screenHeight > 0 &&
                            (snap.screenWidth < 800 || snap.screenHeight < 600));
        bool freshBoot = (snap.uptimeSeconds < 60);
        uint32_t w2 = (tinyDisplay ? 15u : 0u) + (freshBoot ? 10u : 0u);
        AssessmentFinding f2;
        f2.id = "ENV-HW-002";
        f2.module = "anti_sandbox";
        f2.name = "Session display and uptime check";
        f2.triggered = (w2 > 0);
        f2.confidence = w2;
        f2.severity = "info";
        f2.evidence = "display=" + std::to_string(snap.screenWidth) + "x" + std::to_string(snap.screenHeight) +
                      ", uptimeSec=" + std::to_string(snap.uptimeSeconds);
        f2.explanation = f2.triggered
            ? "Unusually small display or very short uptime observed (low confidence alone)"
            : "Display geometry and uptime are within normal ranges";
        if (f2.triggered) {
            score += w2;
            ++independentSignals;
        }
        res.findings.push_back(std::move(f2));
    }

    if (cfg.checkHypervisorArtifacts) {
        // 3. CPUID hypervisor leaf (explicitly distinguishes Windows VBS/Hyper-V from VMware/VirtualBox)
        std::string hvLow = toLowerAscii(snap.hypervisorVendor);
        bool isMicrosoftHv = (hvLow == "microsoft hv");
        bool isKnownDesktopVmHv = (hvLow == "vmwarevmware" || hvLow == "vboxvboxvbox" || hvLow == "kvmkvmkvm" || hvLow == "xenVMMxenVMM");
        AssessmentFinding f;
        f.id = "ENV-HV-001";
        f.module = "anti_sandbox";
        f.name = "CPUID hypervisor vendor inspection";
        f.evidence = std::string("hvBit=") + (snap.hypervisorPresentBit ? "1" : "0") +
                     ", vendor=" + (snap.hypervisorVendor.empty() ? "none" : snap.hypervisorVendor);
        if (isKnownDesktopVmHv) {
            f.triggered = true;
            f.confidence = 40;
            f.severity = "suspicious";
            f.explanation = "Third-party virtualization hypervisor vendor string reported by CPUID";
            score += 40;
            ++independentSignals;
        } else if (snap.hypervisorPresentBit && isMicrosoftHv) {
            // False-positive reduction: Windows 11 with VBS/HVCI sets CPUID "Microsoft Hv" on bare metal!
            f.triggered = false;
            f.confidence = 5;
            f.severity = "info";
            f.explanation = "Microsoft Hyper-V/VBS hypervisor detected; common on normal Windows 10/11 hosts with Memory Integrity";
        } else {
            f.triggered = false;
            f.confidence = 0;
            f.severity = "info";
            f.explanation = "No non-Microsoft hypervisor signature present in CPUID";
        }
        res.findings.push_back(std::move(f));

        // 4. SMBIOS/BIOS firmware metadata consistency
        std::string combinedBios = snap.biosVendor + " | " + snap.systemManufacturer + " | " + snap.systemProductName;
        bool vmBios = containsAnyInsensitive(combinedBios, {"vmware", "virtualbox", "innotek", "qemu", "bochs", "parallels", "xen"});
        bool msVirtual = containsAnyInsensitive(snap.systemProductName, {"virtual machine"});
        AssessmentFinding fb;
        fb.id = "ENV-HV-002";
        fb.module = "anti_sandbox";
        fb.name = "SMBIOS / firmware vendor consistency";
        fb.evidence = combinedBios;
        if (vmBios || msVirtual) {
            fb.triggered = true;
            fb.confidence = vmBios ? 45 : 35;
            fb.severity = "suspicious";
            fb.explanation = "Firmware vendor or product name matches a virtualized guest platform";
            score += fb.confidence;
            ++independentSignals;
        } else {
            fb.triggered = false;
            fb.confidence = 0;
            fb.severity = "info";
            fb.explanation = "Firmware metadata does not advertise a virtualized guest";
        }
        res.findings.push_back(std::move(fb));
    }

    if (cfg.checkSystemConfig) {
        // 5. Windows Sandbox account & guest device drivers
        bool isWdag = (toLowerAscii(snap.currentUsername) == "wdagutilityaccount");
        bool hasVmDevices = !snap.detectedVmDevices.empty();
        AssessmentFinding fs;
        fs.id = "ENV-SYS-001";
        fs.module = "anti_sandbox";
        fs.name = "Sandbox account and guest device artifacts";
        fs.evidence = "user=" + snap.currentUsername + ", vmDevices=" + std::to_string(snap.detectedVmDevices.size());
        if (isWdag || hasVmDevices) {
            fs.triggered = true;
            fs.confidence = isWdag ? 60 : 40;
            fs.severity = isWdag ? "definitive" : "suspicious";
            fs.explanation = isWdag
                ? "Running under Windows Sandbox default account (WDAGUtilityAccount)"
                : "Virtualization guest device interface detected";
            score += fs.confidence;
            ++independentSignals;
        } else {
            fs.triggered = false;
            fs.confidence = 0;
            fs.severity = "info";
            fs.explanation = "No sandbox account or guest virtualization device detected";
        }
        res.findings.push_back(std::move(fs));
    }

    res.confidenceScore = std::min<uint32_t>(score, 100u);

    // Require BOTH score >= threshold AND at least 2 independent signals (unless Windows Sandbox definitive >= 60 + another signal, or score >= 85)
    bool meetsThreshold = (res.confidenceScore >= cfg.minConfidenceToBlock) &&
                          (independentSignals >= 2 || res.confidenceScore >= 85);

    if (meetsThreshold) {
        res.passed = false;
        if (cfg.policy == PolicyAction::Enforce) {
            res.blocked = true;
            res.summary = "Virtualized/sandbox environment detected (confidence=" +
                          std::to_string(res.confidenceScore) + "/100, signals=" +
                          std::to_string(independentSignals) + "); blocked by enforce policy";
        } else {
            res.summary = "Virtualized/sandbox environment detected (confidence=" +
                          std::to_string(res.confidenceScore) + "/100); logged under " + res.policy + " policy";
        }
    } else {
        res.passed = true;
        res.summary = "Environment assessment passed (confidence=" + std::to_string(res.confidenceScore) +
                      "/100, threshold=" + std::to_string(cfg.minConfidenceToBlock) + ")";
    }
    return res;
}

} // namespace dp
