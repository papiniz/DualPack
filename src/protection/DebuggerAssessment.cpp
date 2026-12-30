#include "protection/DebuggerAssessment.hpp"
#include "protection/BinarySignatureDatabase.hpp"
#include "protection/DriverIdentity.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <Psapi.h>
#include <TlHelp32.h>
#include <intrin.h>
#include <winternl.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <vector>

namespace dp {

namespace {

using NtQueryInfoProcFn = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using NtQuerySysInfoFn = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);

NtQueryInfoProcFn resolveNtQueryInfoProc() {
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (!hNt) return nullptr;
    return reinterpret_cast<NtQueryInfoProcFn>(GetProcAddress(hNt, "NtQueryInformationProcess"));
}

NtQuerySysInfoFn resolveNtQuerySysInfo() {
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (!hNt) return nullptr;
    return reinterpret_cast<NtQuerySysInfoFn>(GetProcAddress(hNt, "NtQuerySystemInformation"));
}

// Isolated SEH helper (no C++ objects with destructors in scope)
bool probeCloseInvalidHandleRaisesException() noexcept {
    __try {
        CloseHandle(reinterpret_cast<HANDLE>(static_cast<uintptr_t>(0x00000000DEADBEEFULL)));
        return false;
    } __except (GetExceptionCode() == STATUS_INVALID_HANDLE ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return true;
    }
}

void readDirectPebFlags(bool& beingDebugged, bool& ntGlobalFlagDebug) noexcept {
    beingDebugged = false;
    ntGlobalFlagDebug = false;
#if defined(_M_X64) || defined(__x86_64__)
    const auto* peb = reinterpret_cast<const uint8_t*>(__readgsqword(0x60));
    if (!peb) return;
    beingDebugged = (peb[0x02] != 0);
    uint32_t ntGlobalFlag = 0;
    std::memcpy(&ntGlobalFlag, peb + 0xBC, sizeof(ntGlobalFlag));
    // FLG_HEAP_ENABLE_TAIL_CHECK (0x10) | FLG_HEAP_ENABLE_FREE_CHECK (0x20) | FLG_HEAP_VALIDATE_PARAMETERS (0x40)
    ntGlobalFlagDebug = ((ntGlobalFlag & 0x70u) == 0x70u);
#endif
}

std::string lowerAscii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool detectActiveDebuggerProcess(std::string& matchedName) {
    static const char* kDebuggers[] = {
        "x64dbg.exe", "x32dbg.exe", "x96dbg.exe",
        "windbg.exe", "windbgx.exe", "ollydbg.exe",
        "ida.exe", "ida64.exe", "idaq.exe", "idaq64.exe",
        "cheatengine-x86_64.exe", "cheatengine-x86_64-sse4-avx2.exe", "cheatengine-i386.exe",
        "scylla_x64.exe", "scylla_x86.exe"
    };
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    bool found = false;
    if (Process32FirstW(snap, &pe)) {
        do {
            std::string name = lowerAscii(wideToUtf8(pe.szExeFile));
            for (const char* dbg : kDebuggers) {
                if (name == dbg) {
                    matchedName = name;
                    found = true;
                    break;
                }
            }
        } while (!found && Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

bool readCleanNtdllExportBytes(const char* exportName, uint8_t outBytes[12]) {
    wchar_t sysDir[MAX_PATH]{};
    if (GetSystemDirectoryW(sysDir, MAX_PATH) == 0) return false;
    std::filesystem::path ntPath = std::filesystem::path(sysDir) / L"ntdll.dll";
    auto bytesExp = readFileBytes(ntPath);
    if (!bytesExp || bytesExp.value.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto& disk = bytesExp.value;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(disk.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > disk.size()) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(disk.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    const WORD numSecs = nt->FileHeader.NumberOfSections;
    const auto* secs = IMAGE_FIRST_SECTION(nt);
    auto rvaToOff = [&](uint32_t rva, size_t& off) -> bool {
        for (WORD i = 0; i < numSecs; ++i) {
            uint32_t va = secs[i].VirtualAddress;
            uint32_t sz = std::max<uint32_t>(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
            if (rva >= va && rva < va + sz) {
                uint32_t d = rva - va;
                if (d < secs[i].SizeOfRawData &&
                    static_cast<size_t>(secs[i].PointerToRawData) + d < disk.size()) {
                    off = static_cast<size_t>(secs[i].PointerToRawData) + d;
                    return true;
                }
            }
        }
        return false;
    };

    const auto& expDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    size_t expOff = 0;
    if (expDir.VirtualAddress == 0 || !rvaToOff(expDir.VirtualAddress, expOff) ||
        expOff + sizeof(IMAGE_EXPORT_DIRECTORY) > disk.size()) {
        return false;
    }
    const auto* ed = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(disk.data() + expOff);
    size_t namesOff = 0, funcsOff = 0, ordsOff = 0;
    if (!rvaToOff(ed->AddressOfNames, namesOff) ||
        !rvaToOff(ed->AddressOfFunctions, funcsOff) ||
        !rvaToOff(ed->AddressOfNameOrdinals, ordsOff)) {
        return false;
    }
    const auto* names = reinterpret_cast<const uint32_t*>(disk.data() + namesOff);
    const auto* funcs = reinterpret_cast<const uint32_t*>(disk.data() + funcsOff);
    const auto* ords = reinterpret_cast<const uint16_t*>(disk.data() + ordsOff);

    for (DWORD i = 0; i < ed->NumberOfNames; ++i) {
        size_t nOff = 0;
        if (!rvaToOff(names[i], nOff)) continue;
        const char* curName = reinterpret_cast<const char*>(disk.data() + nOff);
        if (std::strcmp(curName, exportName) == 0) {
            uint16_t ord = ords[i];
            if (ord >= ed->NumberOfFunctions) return false;
            size_t fnOff = 0;
            if (!rvaToOff(funcs[ord], fnOff) || fnOff + 12 > disk.size()) return false;
            std::memcpy(outBytes, disk.data() + fnOff, 12);
            return true;
        }
    }
    return false;
}

} // namespace

bool DebuggerAssessment::checkNtdllExportHooked(const char* exportName, std::string& evidenceOut) {
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (!hNt || !exportName) return false;
    const auto* livePtr = reinterpret_cast<const uint8_t*>(GetProcAddress(hNt, exportName));
    if (!livePtr) return false;

    uint8_t cleanBytes[12]{};
    if (!readCleanNtdllExportBytes(exportName, cleanBytes)) return false;

    // Compare the first 12 bytes of the live ntdll syscall stub against clean on-disk ntdll.dll.
    // Catches ScyllaHide / x64dbg / Frida inline hooks (E9, FF 25, 48 B8, 0xCC) with zero false positives.
    if (std::memcmp(livePtr, cleanBytes, 12) != 0) {
        evidenceOut = std::string(exportName) + " prologue differs from clean on-disk ntdll.dll (inline hook/patch)";
        return true;
    }
    return false;
}

DebuggerSnapshot DebuggerAssessment::collectLiveSnapshot() {
    DebuggerSnapshot snap;
    snap.isDebuggerPresentApi = (IsDebuggerPresent() != FALSE);
    readDirectPebFlags(snap.pebBeingDebugged, snap.pebNtGlobalFlagDebug);

    BOOL remote = FALSE;
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote)) {
        snap.remoteDebuggerPresent = (remote != FALSE);
    }

    if (auto ntQuery = resolveNtQueryInfoProc()) {
        DWORD_PTR debugPort = 0;
        if (ntQuery(GetCurrentProcess(), 7, &debugPort, sizeof(debugPort), nullptr) >= 0 && debugPort != 0) {
            snap.ntDebugPortActive = true;
        }
        HANDLE debugObj = nullptr;
        if (ntQuery(GetCurrentProcess(), 30, &debugObj, sizeof(debugObj), nullptr) >= 0 && debugObj != nullptr) {
            snap.ntDebugObjectHandlePresent = true;
        }
        DWORD debugFlags = 1;
        if (ntQuery(GetCurrentProcess(), 31, &debugFlags, sizeof(debugFlags), nullptr) >= 0 && debugFlags == 0) {
            snap.ntDebugFlagsCleared = true;
        }
    }

    // Kernel debugger status via SystemKernelDebuggerInformation (0x23)
    if (auto ntSys = resolveNtQuerySysInfo()) {
        struct { BOOLEAN enabled; BOOLEAN notPresent; } kdi{};
        if (ntSys(0x23, &kdi, sizeof(kdi), nullptr) >= 0) {
            snap.kernelDebuggerPresent = (kdi.enabled != 0 && kdi.notPresent == 0);
        }
    }

    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &ctx)) {
        snap.hardwareBreakpointsActive = (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0);
    }

    // SEH invalid handle probe (raises STATUS_INVALID_HANDLE under attached debuggers)
    snap.invalidHandleException = probeCloseInvalidHandleRaisesException();

    // Check critical ntdll exports against clean on-disk ntdll.dll (catches ScyllaHide / user-mode hooks)
    static const char* kCriticalExports[] = {
        "NtQueryInformationProcess",
        "NtSetInformationThread",
        "NtGetContextThread",
        "NtQuerySystemInformation",
        "NtClose"
    };
    for (const char* expName : kCriticalExports) {
        std::string ev;
        if (checkNtdllExportHooked(expName, ev)) {
            snap.ntdllSyscallHooksDetected = true;
            if (!snap.ntdllHookEvidence.empty()) snap.ntdllHookEvidence += "; ";
            snap.ntdllHookEvidence += ev;
        }
    }

    // Active debugger process detection (x64dbg, WinDbg, IDA, Cheat Engine, Scylla)
    snap.debuggerProcessDetected = detectActiveDebuggerProcess(snap.debuggerProcessName);

    // Tight deterministic timing check to catch single-stepping
    LARGE_INTEGER freq{}, t0{}, t1{};
    if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0) {
        QueryPerformanceCounter(&t0);
        volatile uint64_t acc = 0x12345678ULL;
        for (int i = 0; i < 64; ++i) acc = (acc * 6364136223846793005ULL) + 1ULL;
        (void)acc;
        QueryPerformanceCounter(&t1);
        double ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
        if (ms > 250.0) {
            snap.timingAnomalyDetected = true;
        }
    }

    // Check TitanHide default device symlink
    snap.titanHideDevicePresent = (GetFileAttributesW(L"\\\\.\\TitanHide") != INVALID_FILE_ATTRIBUTES);

    // Filename-independent scan of small loaded kernel drivers for verified TitanHide markers
    auto db = BinarySignatureDatabase::loadBuiltinVerified();
    std::vector<LPVOID> drivers(512);
    DWORD needed = 0;
    if (EnumDeviceDrivers(drivers.data(), static_cast<DWORD>(drivers.size() * sizeof(LPVOID)), &needed) && needed > 0) {
        size_t count = std::min<size_t>(drivers.size(), needed / sizeof(LPVOID));
        wchar_t pathBuf[MAX_PATH * 2]{};
        wchar_t winDir[MAX_PATH]{};
        GetWindowsDirectoryW(winDir, MAX_PATH);
        std::wstring wRoot(winDir);
        for (size_t i = 0; i < count; ++i) {
            if (GetDeviceDriverFileNameW(drivers[i], pathBuf, static_cast<DWORD>(std::size(pathBuf))) > 0) {
                std::wstring s(pathBuf);
                if (_wcsnicmp(s.c_str(), L"\\SystemRoot\\", 12) == 0) s = wRoot + L"\\" + s.substr(12);
                else if (_wcsnicmp(s.c_str(), L"\\??\\", 4) == 0) s = s.substr(4);
                std::filesystem::path p(s);
                std::error_code ec;
                auto sz = std::filesystem::file_size(p, ec);
                if (ec || sz == 0 || sz > 256 * 1024) continue;
                auto bytes = readFileBytes(p);
                if (!bytes) continue;
                auto matches = db.matchBytes(bytes.value.data(), bytes.value.size(), "kernel_driver");
                for (const auto* m : matches) {
                    if (m->productName == "TitanHide") {
                        snap.titanHideDriverMatched = true;
                        snap.titanHideEvidence = wideToUtf8(p.wstring()) + " matched " + m->signatureId;
                        break;
                    }
                }
                if (snap.titanHideDriverMatched) break;
            }
        }
    }

    wchar_t envBuf[16]{};
    DWORD n = GetEnvironmentVariableW(L"DUALPACK_ALLOW_DEBUGGER", envBuf, static_cast<DWORD>(std::size(envBuf)));
    snap.devOverrideEnabled = (n > 0 && envBuf[0] == L'1');
    return snap;
}

ModuleAssessmentResult DebuggerAssessment::evaluate(const AntiDebuggerConfig& cfg, const DebuggerSnapshot& snap) {
    ModuleAssessmentResult res;
    res.module = "anti_debugger";
    res.enabled = cfg.enabled;
    res.policy = policyActionName(cfg.policy);

    if (!cfg.enabled) {
        res.summary = "Debugger state assessment disabled by configuration";
        return res;
    }

    uint32_t score = 0;

    if (cfg.checkUserModeApi) {
        bool umDbg = snap.isDebuggerPresentApi || snap.pebBeingDebugged || snap.pebNtGlobalFlagDebug || snap.invalidHandleException;
        AssessmentFinding f;
        f.id = "DBG-001";
        f.module = "anti_debugger";
        f.name = "User-mode PEB BeingDebugged / NtGlobalFlag / CloseHandle probe";
        f.triggered = umDbg;
        f.confidence = f.triggered ? 95 : 0;
        f.severity = f.triggered ? "definitive" : "info";
        f.evidence = std::string("IsDebuggerPresent=") + (snap.isDebuggerPresentApi ? "1" : "0") +
                     ", pebBeingDebugged=" + (snap.pebBeingDebugged ? "1" : "0") +
                     ", ntGlobalFlag=" + (snap.pebNtGlobalFlagDebug ? "1" : "0") +
                     ", invalidHandleEx=" + (snap.invalidHandleException ? "1" : "0");
        f.explanation = f.triggered
            ? "A user-mode debugger is attached to this process"
            : "PEB debug flags and invalid-handle behavior are normal";
        if (f.triggered) score = std::max<uint32_t>(score, 95);
        res.findings.push_back(std::move(f));
    }

    if (cfg.checkRemoteDebugger) {
        bool kernelDebug = snap.remoteDebuggerPresent || snap.ntDebugPortActive ||
                           snap.ntDebugObjectHandlePresent || snap.ntDebugFlagsCleared ||
                           snap.kernelDebuggerPresent;
        AssessmentFinding f;
        f.id = "DBG-002";
        f.module = "anti_debugger";
        f.name = "Process & kernel debugging state (NtQueryInformationProcess)";
        f.triggered = kernelDebug;
        f.confidence = f.triggered ? 95 : 0;
        f.severity = f.triggered ? "definitive" : "info";
        f.evidence = std::string("remote=") + (snap.remoteDebuggerPresent ? "1" : "0") +
                     ", debugPort=" + (snap.ntDebugPortActive ? "1" : "0") +
                     ", debugObj=" + (snap.ntDebugObjectHandlePresent ? "1" : "0") +
                     ", debugFlagsCleared=" + (snap.ntDebugFlagsCleared ? "1" : "0") +
                     ", kernelDbg=" + (snap.kernelDebuggerPresent ? "1" : "0");
        f.explanation = f.triggered
            ? "Process or kernel debugging state indicates an attached debugger"
            : "ProcessDebugPort, ProcessDebugObjectHandle, and ProcessDebugFlags are normal";
        if (f.triggered) score = std::max<uint32_t>(score, 95);
        res.findings.push_back(std::move(f));
    }

    if (cfg.checkHardwareBreakpoints) {
        AssessmentFinding f;
        f.id = "DBG-003";
        f.module = "anti_debugger";
        f.name = "Hardware debug registers (Dr0-Dr3)";
        f.triggered = snap.hardwareBreakpointsActive;
        f.confidence = f.triggered ? 80 : 0;
        f.severity = f.triggered ? "suspicious" : "info";
        f.evidence = std::string("Dr0_Dr3_NonZero=") + (f.triggered ? "true" : "false");
        f.explanation = f.triggered
            ? "Active hardware breakpoint register detected on current thread"
            : "Thread debug registers Dr0-Dr3 are clear";
        if (f.triggered) score = std::max<uint32_t>(score, 80);
        res.findings.push_back(std::move(f));
    }

    // ntdll.dll syscall stub hook check (ScyllaHide / x64dbg / Frida user-mode hooking)
    {
        AssessmentFinding f;
        f.id = "DBG-NTDLL-HOOK";
        f.module = "anti_debugger";
        f.name = "ntdll.dll syscall prologue integrity (ScyllaHide / inline hooks)";
        f.triggered = snap.ntdllSyscallHooksDetected;
        f.confidence = f.triggered ? 95 : 0;
        f.severity = f.triggered ? "definitive" : "info";
        f.evidence = f.triggered ? snap.ntdllHookEvidence : "Critical ntdll.dll syscall prologues match clean on-disk ntdll.dll";
        f.explanation = f.triggered
            ? "User-mode API hooks detected on critical ntdll debugging functions (e.g. ScyllaHide)"
            : "No user-mode inline hooks detected on critical ntdll exports";
        if (f.triggered) score = std::max<uint32_t>(score, 95);
        res.findings.push_back(std::move(f));
    }

    // Active debugger tool process detection
    {
        AssessmentFinding f;
        f.id = "DBG-PROC";
        f.module = "anti_debugger";
        f.name = "Active debugger process check";
        f.triggered = snap.debuggerProcessDetected;
        f.confidence = f.triggered ? 85 : 0;
        f.severity = f.triggered ? "suspicious" : "info";
        f.evidence = f.triggered ? ("Active process: " + snap.debuggerProcessName) : "No interactive debugger process detected";
        f.explanation = f.triggered
            ? ("An active interactive debugger (" + snap.debuggerProcessName + ") is running on this host")
            : "No known interactive debugger executable is running";
        if (f.triggered) score = std::max<uint32_t>(score, 85);
        res.findings.push_back(std::move(f));
    }

    // Timing / single-step anomaly
    if (snap.timingAnomalyDetected) {
        AssessmentFinding f;
        f.id = "DBG-TIMING";
        f.module = "anti_debugger";
        f.name = "Execution timing / single-step check";
        f.triggered = true;
        f.confidence = 75;
        f.severity = "suspicious";
        f.evidence = "Deterministic loop exceeded 250ms threshold";
        f.explanation = "Severe execution delay consistent with interactive single-stepping";
        score = std::max<uint32_t>(score, 75);
        res.findings.push_back(std::move(f));
    }

    // TitanHide / kernel debugger-hiding driver assessment
    {
        bool th = snap.titanHideDevicePresent || snap.titanHideDriverMatched;
        AssessmentFinding f;
        f.id = "DBG-TITANHIDE";
        f.module = "anti_debugger";
        f.name = "TitanHide / kernel debug-hiding driver assessment";
        f.triggered = th;
        f.confidence = snap.titanHideDriverMatched ? 90 : (snap.titanHideDevicePresent ? 80 : 0);
        f.severity = th ? "definitive" : "info";
        f.evidence = std::string("devicePresent=") + (snap.titanHideDevicePresent ? "1" : "0") +
                     (snap.titanHideEvidence.empty() ? "" : (", " + snap.titanHideEvidence));
        f.explanation = th
            ? "TitanHide device interface or verified binary marker detected on host"
            : "No TitanHide device or verified driver markers detected";
        if (th) score = std::max<uint32_t>(score, f.confidence);
        res.findings.push_back(std::move(f));
    }

    res.confidenceScore = score;
    if (score > 0) {
        if (cfg.allowInDevEnv && snap.devOverrideEnabled) {
            res.passed = true;
            res.blocked = false;
            res.summary = "Debugger or debug-hiding anomaly detected, permitted via DUALPACK_ALLOW_DEBUGGER=1 dev override";
        } else {
            res.passed = false;
            res.blocked = (cfg.policy == PolicyAction::Enforce || cfg.policy == PolicyAction::Terminate);
            res.summary = res.blocked
                ? "Debugger or debug-hiding anomaly detected (confidence=" + std::to_string(score) + "); blocked"
                : "Debugger state anomaly recorded under " + res.policy + " policy";
        }
    } else {
        res.passed = true;
        res.summary = "No debugger, ntdll hook, or kernel debug-hiding anomaly detected";
    }
    return res;
}

} // namespace dp
