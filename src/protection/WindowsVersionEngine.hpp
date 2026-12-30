#pragma once

#include "protection/ProtectionTypes.hpp"
#include <cstdint>
#include <string>

namespace dp {

struct WindowsVersionConfig {
    bool enabled = false;
    PolicyAction policy = PolicyAction::Enforce;
    std::string minVersionPreset = "win10_1809"; // win10_1809..win11_25h2, custom
    uint32_t customMinBuild = 17763;
    std::string requiredArch = "any"; // "any", "x64", "arm64"
    bool detectVersionSpoofing = true; // Cross-check RtlGetVersion vs KUSER_SHARED_DATA vs ntoskrnl.exe/ntdll.dll vs Registry
};

struct WindowsVersionSnapshot {
    uint32_t rtlMajor = 0;
    uint32_t rtlMinor = 0;
    uint32_t rtlBuild = 0;
    uint32_t kuserMajor = 0;
    uint32_t kuserMinor = 0;
    uint32_t kuserBuild = 0;
    uint32_t ntoskrnlBuild = 0;
    uint32_t ntdllBuild = 0;
    uint32_t registryBuild = 0;
    std::string architecture; // "x64", "arm64", "x86"
    bool winVerPatchDevicePresent = false; // \\.\WinVerPatch (HideYourVersion)
    bool hyvServicePresent = false;        // HKLM\SYSTEM\CurrentControlSet\Services\HyVEarlyPatch
};

class WindowsVersionEngine {
public:
    // Maps verified GA Windows preset IDs to exact minimum build numbers.
    // Returns Fail for unreleased/unverified presets (e.g., win11_26h1 / win11_26h2).
    static Expected<uint32_t> minBuildForPreset(const std::string& presetId, uint32_t customMinBuild);

    static WindowsVersionSnapshot collectLiveSnapshot();
    static ModuleAssessmentResult evaluate(const WindowsVersionConfig& cfg, const WindowsVersionSnapshot& snap);
    static ModuleAssessmentResult evaluateLive(const WindowsVersionConfig& cfg) {
        return evaluate(cfg, collectLiveSnapshot());
    }
};

} // namespace dp
