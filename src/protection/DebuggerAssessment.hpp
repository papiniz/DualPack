#pragma once

#include "protection/ProtectionTypes.hpp"
#include <string>

namespace dp {

struct DebuggerSnapshot {
    bool isDebuggerPresentApi = false;
    bool pebBeingDebugged = false;
    bool pebNtGlobalFlagDebug = false;
    bool remoteDebuggerPresent = false;
    bool ntDebugPortActive = false;
    bool ntDebugObjectHandlePresent = false;
    bool ntDebugFlagsCleared = false; // ProcessDebugFlags == 0 indicates debugging
    bool kernelDebuggerPresent = false;
    bool hardwareBreakpointsActive = false;
    bool invalidHandleException = false;
    bool ntdllSyscallHooksDetected = false;
    std::string ntdllHookEvidence;
    bool debuggerProcessDetected = false;
    std::string debuggerProcessName;
    bool timingAnomalyDetected = false;
    bool titanHideDevicePresent = false; // \\.\TitanHide
    bool titanHideDriverMatched = false;
    std::string titanHideEvidence;
    bool devOverrideEnabled = false;
};

class DebuggerAssessment {
public:
    static DebuggerSnapshot collectLiveSnapshot();
    static ModuleAssessmentResult evaluate(const AntiDebuggerConfig& cfg, const DebuggerSnapshot& snap);
    static ModuleAssessmentResult evaluateLive(const AntiDebuggerConfig& cfg) {
        return evaluate(cfg, collectLiveSnapshot());
    }

    // Compares a critical ntdll export's live bytes against its clean on-disk bytes.
    static bool checkNtdllExportHooked(const char* exportName, std::string& evidenceOut);
};

} // namespace dp
