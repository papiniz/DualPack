#include "protection/WindowsVersionEngine.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>

namespace dp {

namespace {

uint32_t readFileBuildNumber(const std::wstring& fullPath) {
    DWORD dummy = 0;
    DWORD sz = GetFileVersionInfoSizeW(fullPath.c_str(), &dummy);
    if (sz == 0) return 0;
    std::vector<uint8_t> buf(sz);
    if (!GetFileVersionInfoW(fullPath.c_str(), 0, sz, buf.data())) return 0;
    VS_FIXEDFILEINFO* ffi = nullptr;
    UINT len = 0;
    if (!VerQueryValueW(buf.data(), L"\\", reinterpret_cast<LPVOID*>(&ffi), &len) || !ffi || len < sizeof(VS_FIXEDFILEINFO)) {
        return 0;
    }
    return HIWORD(ffi->dwFileVersionLS);
}

uint32_t readRegistryBuild() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                      0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return 0;
    }
    wchar_t buf[64]{};
    DWORD cb = sizeof(buf) - sizeof(wchar_t);
    DWORD type = 0;
    uint32_t val = 0;
    if (RegQueryValueExW(hKey, L"CurrentBuildNumber", nullptr, &type, reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS &&
        type == REG_SZ) {
        val = static_cast<uint32_t>(std::wcstoul(buf, nullptr, 10));
    }
    RegCloseKey(hKey);
    return val;
}

bool regKeyExists(HKEY root, const wchar_t* subKey) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return true;
    }
    return false;
}

} // namespace

Expected<uint32_t> WindowsVersionEngine::minBuildForPreset(const std::string& presetId, uint32_t customMinBuild) {
    if (presetId == "win10_1809") return Expected<uint32_t>::Ok(17763);
    if (presetId == "win10_1903") return Expected<uint32_t>::Ok(18362);
    if (presetId == "win10_2004") return Expected<uint32_t>::Ok(19041);
    if (presetId == "win10_21h2") return Expected<uint32_t>::Ok(19044);
    if (presetId == "win10_22h2") return Expected<uint32_t>::Ok(19045);
    if (presetId == "win11_21h2") return Expected<uint32_t>::Ok(22000);
    if (presetId == "win11_22h2") return Expected<uint32_t>::Ok(22621);
    if (presetId == "win11_23h2") return Expected<uint32_t>::Ok(22631);
    if (presetId == "win11_24h2") return Expected<uint32_t>::Ok(26100);
    if (presetId == "win11_25h2") return Expected<uint32_t>::Ok(26200);
    if (presetId == "win11_26h1" || presetId == "win11_26h2") {
        return Expected<uint32_t>::Fail(
            "Preset '" + presetId + "' is not a verified GA Windows build; select a verified release or use 'custom' with an explicit build number");
    }
    if (presetId == "custom") {
        if (customMinBuild < 10240 || customMinBuild > 65535) {
            return Expected<uint32_t>::Fail("custom_min_build must be between 10240 and 65535");
        }
        return Expected<uint32_t>::Ok(customMinBuild);
    }
    return Expected<uint32_t>::Fail("Unknown Windows version preset: " + presetId);
}

WindowsVersionSnapshot WindowsVersionEngine::collectLiveSnapshot() {
    WindowsVersionSnapshot snap;

    // 1. RtlGetVersion (ntdll.dll)
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (hNt) {
        using RtlGetVersionFn = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);
        auto fn = reinterpret_cast<RtlGetVersionFn>(GetProcAddress(hNt, "RtlGetVersion"));
        if (fn) {
            RTL_OSVERSIONINFOW vi{};
            vi.dwOSVersionInfoSize = sizeof(vi);
            if (fn(&vi) == 0) {
                snap.rtlMajor = vi.dwMajorVersion;
                snap.rtlMinor = vi.dwMinorVersion;
                snap.rtlBuild = vi.dwBuildNumber;
            }
        }
    }

    // 2. KUSER_SHARED_DATA read-only user-mode mapping (0x7FFE0000)
    //    0x260 = NtBuildNumber, 0x26C = NtMajorVersion, 0x270 = NtMinorVersion
    const auto* kuser = reinterpret_cast<const uint8_t*>(0x7FFE0000ULL);
    uint32_t kuBuild = 0, kuMaj = 0, kuMin = 0;
    std::memcpy(&kuBuild, kuser + 0x260, sizeof(uint32_t));
    std::memcpy(&kuMaj, kuser + 0x26C, sizeof(uint32_t));
    std::memcpy(&kuMin, kuser + 0x270, sizeof(uint32_t));
    snap.kuserBuild = kuBuild & 0xFFFFU;
    snap.kuserMajor = kuMaj;
    snap.kuserMinor = kuMin;

    // 3. On-disk signed OS kernel/ntdll binaries (unaffected by in-memory/registry version patchers!)
    wchar_t sysDir[MAX_PATH]{};
    if (GetSystemDirectoryW(sysDir, MAX_PATH) > 0) {
        std::wstring base(sysDir);
        snap.ntoskrnlBuild = readFileBuildNumber(base + L"\\ntoskrnl.exe");
        snap.ntdllBuild = readFileBuildNumber(base + L"\\ntdll.dll");
    }

    // 4. Registry CurrentVersion
    snap.registryBuild = readRegistryBuild();

    // 5. Architecture
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    switch (si.wProcessorArchitecture) {
        case PROCESSOR_ARCHITECTURE_AMD64: snap.architecture = "x64"; break;
        case PROCESSOR_ARCHITECTURE_ARM64: snap.architecture = "arm64"; break;
        case PROCESSOR_ARCHITECTURE_INTEL: snap.architecture = "x86"; break;
        default: snap.architecture = "unknown"; break;
    }

    // 6. Version patcher artifact checks (HideYourVersion: \Device\WinVerPatch & HyVEarlyPatch service)
    snap.winVerPatchDevicePresent = (GetFileAttributesW(L"\\\\.\\WinVerPatch") != INVALID_FILE_ATTRIBUTES);
    snap.hyvServicePresent = regKeyExists(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\HyVEarlyPatch");

    return snap;
}

ModuleAssessmentResult WindowsVersionEngine::evaluate(const WindowsVersionConfig& cfg, const WindowsVersionSnapshot& snap) {
    ModuleAssessmentResult res;
    res.module = "windows_compatibility";
    res.enabled = cfg.enabled;
    res.policy = policyActionName(cfg.policy);

    if (!cfg.enabled) {
        res.summary = "Windows version compatibility checks disabled";
        return res;
    }

    auto minBuildExp = minBuildForPreset(cfg.minVersionPreset, cfg.customMinBuild);
    if (!minBuildExp) {
        res.passed = false;
        res.blocked = (cfg.policy == PolicyAction::Enforce);
        res.confidenceScore = 100;
        res.summary = minBuildExp.error;
        AssessmentFinding fe;
        fe.id = "WIN-CFG-001";
        fe.module = res.module;
        fe.name = "Windows version preset validation";
        fe.triggered = true;
        fe.confidence = 100;
        fe.severity = "error";
        fe.explanation = minBuildExp.error;
        fe.evidence = "preset=" + cfg.minVersionPreset;
        res.findings.push_back(std::move(fe));
        return res;
    }
    uint32_t requiredBuild = minBuildExp.value;

    // Anti-spoofing cross-check across all available sources (counter against HideYourVersion & similar patchers)
    bool spoofDetected = false;
    std::string spoofEvidence;
    uint32_t trustedBuild = snap.rtlBuild;

    auto collectMin = [&](uint32_t b) {
        if (b >= 10240) {
            if (trustedBuild == 0 || b < trustedBuild) trustedBuild = b;
        }
    };
    collectMin(snap.rtlBuild);
    collectMin(snap.kuserBuild);
    collectMin(snap.ntoskrnlBuild);
    collectMin(snap.ntdllBuild);

    if (cfg.detectVersionSpoofing) {
        // Note: Windows 10 20H2/21H1/21H2/22H2 enablement packages keep ntoskrnl=19041 while rtlBuild=19042..19045;
        // Win11 23H2 keeps ntoskrnl=22621 while rtlBuild=22631; Win11 25H2 keeps ntoskrnl=26100 while rtlBuild=26200.
        // Allow small enablement-package delta (<= 150) while catching cross-major/cross-generation spoofing (e.g., 19045 -> 26200)!
        auto largeDelta = [](uint32_t a, uint32_t b) {
            if (a == 0 || b == 0) return false;
            uint32_t diff = (a > b) ? (a - b) : (b - a);
            return diff > 150;
        };

        if (largeDelta(snap.rtlBuild, snap.ntoskrnlBuild) ||
            largeDelta(snap.kuserBuild, snap.ntoskrnlBuild) ||
            largeDelta(snap.rtlBuild, snap.ntdllBuild) ||
            largeDelta(snap.registryBuild, snap.ntoskrnlBuild) ||
            (snap.rtlBuild != 0 && snap.kuserBuild != 0 && snap.rtlBuild != snap.kuserBuild)) {
            spoofDetected = true;
            spoofEvidence = "rtl=" + std::to_string(snap.rtlBuild) +
                            ", kuser=" + std::to_string(snap.kuserBuild) +
                            ", ntoskrnl=" + std::to_string(snap.ntoskrnlBuild) +
                            ", ntdll=" + std::to_string(snap.ntdllBuild) +
                            ", reg=" + std::to_string(snap.registryBuild);
        }
        if (snap.winVerPatchDevicePresent || snap.hyvServicePresent) {
            spoofDetected = true;
            if (!spoofEvidence.empty()) spoofEvidence += "; ";
            spoofEvidence += std::string("WinVerPatchDevice=") + (snap.winVerPatchDevicePresent ? "1" : "0") +
                             ", HyVEarlyPatchSvc=" + (snap.hyvServicePresent ? "1" : "0");
        }

        AssessmentFinding fs;
        fs.id = "WIN-SPOOF-001";
        fs.module = res.module;
        fs.name = "OS version multi-source consistency (anti-spoofing)";
        fs.triggered = spoofDetected;
        fs.confidence = spoofDetected ? 95 : 0;
        fs.severity = spoofDetected ? "definitive" : "info";
        fs.evidence = spoofDetected ? spoofEvidence : ("rtl=" + std::to_string(snap.rtlBuild) + ", ntoskrnl=" + std::to_string(snap.ntoskrnlBuild));
        fs.explanation = spoofDetected
            ? "OS version mismatch or version-patcher artifact detected between runtime API/KUSER_SHARED_DATA and signed OS binaries"
            : "RtlGetVersion, KUSER_SHARED_DATA, ntoskrnl.exe, ntdll.dll, and Registry are consistent";
        res.findings.push_back(std::move(fs));
    }

    // If spoofing was detected, evaluate minimum build against the conservative lowest binary-backed build;
    // otherwise use rtlBuild (preserving enablement-package builds like 19045 / 22631 / 26200).
    uint32_t effectiveBuild = spoofDetected ? trustedBuild : (snap.rtlBuild != 0 ? snap.rtlBuild : trustedBuild);
    bool buildOk = (effectiveBuild >= requiredBuild);

    AssessmentFinding fb;
    fb.id = "WIN-BUILD-001";
    fb.module = res.module;
    fb.name = "Minimum Windows build requirement";
    fb.triggered = !buildOk;
    fb.confidence = buildOk ? 0 : 100;
    fb.severity = buildOk ? "info" : "definitive";
    fb.evidence = "effectiveBuild=" + std::to_string(effectiveBuild) + ", requiredBuild=" + std::to_string(requiredBuild);
    fb.explanation = buildOk
        ? "Host Windows build satisfies the configured minimum requirement"
        : ("Host Windows build " + std::to_string(effectiveBuild) + " is below required minimum build " + std::to_string(requiredBuild));
    res.findings.push_back(std::move(fb));

    bool archOk = (cfg.requiredArch == "any" || cfg.requiredArch.empty() || snap.architecture == cfg.requiredArch);
    AssessmentFinding fa;
    fa.id = "WIN-ARCH-001";
    fa.module = res.module;
    fa.name = "OS architecture requirement";
    fa.triggered = !archOk;
    fa.confidence = archOk ? 0 : 100;
    fa.severity = archOk ? "info" : "definitive";
    fa.evidence = "hostArch=" + snap.architecture + ", requiredArch=" + cfg.requiredArch;
    fa.explanation = archOk ? "Host CPU architecture matches requirement" : "Host architecture does not satisfy policy";
    res.findings.push_back(std::move(fa));

    bool failed = (!buildOk || !archOk || spoofDetected);
    res.passed = !failed;
    res.confidenceScore = failed ? 100 : 0;
    if (failed) {
        res.blocked = (cfg.policy == PolicyAction::Enforce);
        if (spoofDetected) {
            res.summary = "Windows version spoofing detected (" + spoofEvidence + ")";
        } else if (!buildOk) {
            res.summary = "Unsupported Windows build " + std::to_string(effectiveBuild) + " (minimum required: " + std::to_string(requiredBuild) + ")";
        } else {
            res.summary = "Unsupported architecture '" + snap.architecture + "' (required: " + cfg.requiredArch + ")";
        }
    } else {
        res.summary = "Windows build " + std::to_string(effectiveBuild) + " (" + snap.architecture + ") meets minimum build " + std::to_string(requiredBuild);
    }
    return res;
}

} // namespace dp
