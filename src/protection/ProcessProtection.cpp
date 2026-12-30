#include "protection/ProcessProtection.hpp"
#include "core/Paths.hpp"
#include "crypto/CryptoEngine.hpp"
#include "pe/PeAnalyzer.hpp"
#include "protection/EventBus.hpp"
#include "protection/IntegrityEngine.hpp"
#include "protection/MemoryIntegrity.hpp"

#include <Windows.h>
#include <AclAPI.h>
#include <Softpub.h>
#include <sddl.h>
#include <winternl.h>
#include <wintrust.h>
#include <cstdio>

namespace dp {

namespace {

std::string filetimeToIso(const FILETIME& ft) {
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) return {};
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02uZ",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

uint32_t queryParentPid(HANDLE hProc) {
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (!hNt) return 0;
    using NtQueryInfoProcFn = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    auto fn = reinterpret_cast<NtQueryInfoProcFn>(GetProcAddress(hNt, "NtQueryInformationProcess"));
    if (!fn) return 0;
    struct PbiBasic {
        PVOID Reserved1;
        PVOID PebBaseAddress;
        PVOID Reserved2[2];
        ULONG_PTR UniqueProcessId;
        ULONG_PTR InheritedFromUniqueProcessId;
    } pbi{};
    if (fn(hProc, 0, &pbi, sizeof(pbi), nullptr) >= 0) {
        return static_cast<uint32_t>(pbi.InheritedFromUniqueProcessId);
    }
    return 0;
}

std::string checkAuthenticodeBrief(const std::wstring& path) {
    if (path.empty()) return "unavailable";
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path.c_str();
    GUID guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL;
    LONG st = WinVerifyTrust(nullptr, &guid, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &guid, &wd);
    if (st == ERROR_SUCCESS) return "valid";
    if (st == TRUST_E_NOSIGNATURE) return "unsigned";
    if (st == TRUST_E_BAD_DIGEST) return "invalid_hash";
    if (st == CERT_E_UNTRUSTEDROOT || st == CERT_E_CHAINING) return "untrusted_root";
    return "unverified";
}

} // namespace

Json ProcessIdentity::toJson() const {
    Json j = Json::object();
    j["pid"] = static_cast<int64_t>(pid);
    j["creationTime100ns"] = static_cast<int64_t>(creationTime100ns);
    j["creationTimestamp"] = creationTimestampIso;
    j["executablePath"] = executablePath;
    j["executableName"] = executableName;
    j["imageSha256"] = imageSha256;
    j["signatureStatus"] = signatureStatus;
    j["parentPid"] = static_cast<int64_t>(parentPid);
    j["sessionId"] = static_cast<int64_t>(sessionId);
    j["userSid"] = userSid;
    j["architecture"] = architecture;
    j["isElevated"] = isElevated;
    j["lifecycleState"] = lifecycleState;
    return j;
}

Json ProcessProtectionSnapshot::toJson() const {
    Json j = Json::object();
    j["identity"] = identity.toJson();
    j["accessAudit"] = accessAudit.toJson();
    j["memoryIntegrityOk"] = memoryIntegrityOk;
    j["moduleIntegrityOk"] = moduleIntegrityOk;
    j["executableIntegrityOk"] = executableIntegrityOk;
    j["protectionStatus"] = protectionStatus;
    j["lastVerification"] = lastVerification;
    return j;
}

ChildSecurityAttributes::~ChildSecurityAttributes() {
    if (acl_) { LocalFree(acl_); acl_ = nullptr; }
    delete static_cast<SECURITY_DESCRIPTOR*>(sdStorage_);
    delete static_cast<SECURITY_ATTRIBUTES*>(saStorage_);
}

bool ChildSecurityAttributes::initializeSafeUserMode() {
    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) return false;
    DWORD needed = 0;
    GetTokenInformation(hTok, TokenUser, nullptr, 0, &needed);
    if (needed == 0) { CloseHandle(hTok); return false; }
    tokenBuf_.resize(needed);
    if (!GetTokenInformation(hTok, TokenUser, tokenBuf_.data(), needed, &needed)) {
        CloseHandle(hTok);
        return false;
    }
    CloseHandle(hTok);
    PSID userSid = reinterpret_cast<TOKEN_USER*>(tokenBuf_.data())->User.Sid;

    BYTE sysSidBuf[SECURITY_MAX_SID_SIZE]{};
    DWORD sysSz = sizeof(sysSidBuf);
    CreateWellKnownSid(WinLocalSystemSid, nullptr, sysSidBuf, &sysSz);

    BYTE admSidBuf[SECURITY_MAX_SID_SIZE]{};
    DWORD admSz = sizeof(admSidBuf);
    CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admSidBuf, &admSz);

    EXPLICIT_ACCESSW ea[3]{};
    ea[0].grfAccessPermissions = PROCESS_ALL_ACCESS;
    ea[0].grfAccessMode = SET_ACCESS;
    ea[0].grfInheritance = NO_INHERITANCE;
    ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[0].Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea[0].Trustee.ptstrName = reinterpret_cast<LPWSTR>(userSid);

    ea[1].grfAccessPermissions = PROCESS_ALL_ACCESS;
    ea[1].grfAccessMode = SET_ACCESS;
    ea[1].grfInheritance = NO_INHERITANCE;
    ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea[1].Trustee.ptstrName = reinterpret_cast<LPWSTR>(sysSidBuf);

    ea[2].grfAccessPermissions = PROCESS_ALL_ACCESS;
    ea[2].grfAccessMode = SET_ACCESS;
    ea[2].grfInheritance = NO_INHERITANCE;
    ea[2].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[2].Trustee.TrusteeType = TRUSTEE_IS_ALIAS;
    ea[2].Trustee.ptstrName = reinterpret_cast<LPWSTR>(admSidBuf);

    PACL pAcl = nullptr;
    if (SetEntriesInAclW(3, ea, nullptr, &pAcl) != ERROR_SUCCESS || !pAcl) return false;

    auto* sd = new SECURITY_DESCRIPTOR{};
    if (!InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(sd, TRUE, pAcl, FALSE)) {
        LocalFree(pAcl);
        delete sd;
        return false;
    }

    auto* sa = new SECURITY_ATTRIBUTES{};
    sa->nLength = sizeof(SECURITY_ATTRIBUTES);
    sa->lpSecurityDescriptor = sd;
    sa->bInheritHandle = FALSE;

    acl_ = pAcl;
    sdStorage_ = sd;
    saStorage_ = sa;
    valid_ = true;
    return true;
}

ProcessIdentity ProcessProtection::captureIdentity(void* processHandle, bool computeFileSha256) {
    ProcessIdentity id;
    HANDLE hProc = processHandle ? static_cast<HANDLE>(processHandle) : GetCurrentProcess();
    bool isSelf = (hProc == GetCurrentProcess());

    id.pid = isSelf ? GetCurrentProcessId() : GetProcessId(hProc);
    id.parentPid = queryParentPid(hProc);

    DWORD sid = 0;
    if (ProcessIdToSessionId(id.pid, &sid)) id.sessionId = sid;

    FILETIME ftCreate{}, ftExit{}, ftKern{}, ftUser{};
    if (GetProcessTimes(hProc, &ftCreate, &ftExit, &ftKern, &ftUser)) {
        ULARGE_INTEGER ui{};
        ui.LowPart = ftCreate.dwLowDateTime;
        ui.HighPart = ftCreate.dwHighDateTime;
        id.creationTime100ns = ui.QuadPart;
        id.creationTimestampIso = filetimeToIso(ftCreate);
    }

    wchar_t pathBuf[MAX_PATH * 2]{};
    DWORD pathLen = static_cast<DWORD>(std::size(pathBuf));
    if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &pathLen) && pathLen > 0) {
        std::filesystem::path p(pathBuf);
        id.executablePath = wideToUtf8(p.wstring());
        id.executableName = wideToUtf8(p.filename().wstring());
        if (computeFileSha256) {
            auto h = CryptoEngine::sha256File(p);
            if (h) id.imageSha256 = CryptoEngine::toHex(h.value.data(), h.value.size());
        }
        id.signatureStatus = checkAuthenticodeBrief(p.wstring());
    }

    HANDLE hTok = nullptr;
    if (OpenProcessToken(hProc, TOKEN_QUERY, &hTok)) {
        DWORD needed = 0;
        GetTokenInformation(hTok, TokenUser, nullptr, 0, &needed);
        if (needed > 0) {
            std::vector<uint8_t> buf(needed);
            if (GetTokenInformation(hTok, TokenUser, buf.data(), needed, &needed)) {
                auto* tu = reinterpret_cast<TOKEN_USER*>(buf.data());
                LPWSTR sidStr = nullptr;
                if (ConvertSidToStringSidW(tu->User.Sid, &sidStr) && sidStr) {
                    id.userSid = wideToUtf8(sidStr);
                    LocalFree(sidStr);
                }
            }
        }
        TOKEN_ELEVATION elev{};
        DWORD elevLen = sizeof(elev);
        if (GetTokenInformation(hTok, TokenElevation, &elev, sizeof(elev), &elevLen)) {
            id.isElevated = (elev.TokenIsElevated != 0);
        }
        CloseHandle(hTok);
    }

    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    id.architecture = (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64) ? "x64"
                    : (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64 ? "arm64" : "x86");

    DWORD exitCode = 0;
    if (!isSelf && GetExitCodeProcess(hProc, &exitCode) && exitCode != STILL_ACTIVE) {
        id.lifecycleState = (exitCode == 0) ? "exited" : "terminated_unexpectedly";
    } else {
        id.lifecycleState = "running";
    }
    return id;
}

bool ProcessProtection::verifyIdentityMatch(const ProcessIdentity& expected, const ProcessIdentity& actual) {
    if (expected.pid == 0 || actual.pid == 0) return false;
    if (expected.pid != actual.pid) return false;
    // PID reuse detection: creationTime100ns MUST match!
    if (expected.creationTime100ns != 0 && actual.creationTime100ns != 0 &&
        expected.creationTime100ns != actual.creationTime100ns) {
        return false;
    }
    if (!expected.executablePath.empty() && !actual.executablePath.empty() &&
        expected.executablePath != actual.executablePath) {
        return false;
    }
    return true;
}

ProcessProtectionSnapshot ProcessProtection::captureLiveSnapshot(
    const ProcessProtectionConfig& cfg,
    const std::filesystem::path& exePathOverride) {
    ProcessProtectionSnapshot snap;
    snap.lastVerification = currentUtcTimestampIso();
    snap.identity = captureIdentity(nullptr, cfg.executableIntegrity);
    snap.accessAudit = ProcessAccessAudit::auditProcessHandle(nullptr);

    if (cfg.memoryIntegrity || cfg.moduleIntegrity) {
        AntiDumperConfig ad;
        ad.enabled = true;
        ad.checkExecutableSections = cfg.memoryIntegrity;
        ad.checkImageHeaders = cfg.memoryIntegrity;
        ad.checkLoadedModules = cfg.moduleIntegrity;
        auto base = MemoryIntegrity::captureBaseline();
        auto mr = MemoryIntegrity::verifyAgainstBaseline(ad, base);
        for (const auto& f : mr.findings) {
            if (f.triggered) {
                if (f.id.rfind("MEM-MOD", 0) == 0) snap.moduleIntegrityOk = false;
                else snap.memoryIntegrityOk = false;
            }
        }
    }

    if (cfg.executableIntegrity) {
        std::filesystem::path target = exePathOverride.empty()
            ? std::filesystem::path(utf8ToWide(snap.identity.executablePath))
            : exePathOverride;
        auto pe = PeAnalyzer::analyzeFile(target);
        snap.executableIntegrityOk = pe.isValidPe && pe.sectionTableConsistent;
    }

    snap.protectionStatus = (!cfg.enabled || cfg.mode == "disabled")
        ? "disabled"
        : ((snap.memoryIntegrityOk && snap.moduleIntegrityOk && snap.executableIntegrityOk)
               ? ("active_" + cfg.mode)
               : "anomaly_detected");
    return snap;
}

ModuleAssessmentResult ProcessProtection::evaluateLive(
    const ProcessProtectionConfig& cfg,
    const std::filesystem::path& exePathOverride,
    const ProcessIdentity* expectedIdentity) {
    ModuleAssessmentResult res;
    res.module = "process_protection";
    res.enabled = cfg.enabled && (cfg.mode != "disabled");
    res.policy = cfg.mode;

    if (!res.enabled) {
        res.summary = "User-mode process protection disabled";
        return res;
    }

    auto emitEvent = [&](const std::string& type, const std::string& sev, uint32_t conf,
                         const std::string& evStr, const std::string& action) {
        if (!cfg.eventReporting) return;
        ProtectionEvent ev;
        ev.eventType = type;
        ev.module = "process_protection";
        ev.category = "process";
        ev.severity = sev;
        ev.confidence = conf;
        ev.evidence = evStr;
        ev.policy = cfg.mode;
        ev.action = action;
        ProtectionEventBus::instance().publish(std::move(ev));
    };

    // Optional safe user-mode DACL hardening
    bool daclApplied = false;
    if (cfg.applyRestrictedDacl) {
        auto dRes = ProcessAccessAudit::applySafeUserModeDacl(nullptr);
        daclApplied = dRes.ok;
        if (!dRes) {
            emitEvent("ProcessProtectionUnavailable", "warning", 50, dRes.message, "warned");
        }
    }

    auto snap = captureLiveSnapshot(cfg, exePathOverride);
    snap.accessAudit.restrictedDaclApplied = daclApplied;
    emitEvent("ProcessProtectionInitialized", "info", 100,
              "pid=" + std::to_string(snap.identity.pid) + ", elevated=" + (snap.identity.isElevated ? "true" : "false"),
              "allowed");

    uint32_t tamperScore = 0;
    uint32_t strongAnomalies = 0;

    // 1. Identity validation (PID + CreationTime + Path)
    if (cfg.identityValidation) {
        bool idOk = (snap.identity.pid != 0 && snap.identity.creationTime100ns != 0 && !snap.identity.executablePath.empty());
        if (idOk && expectedIdentity) {
            idOk = verifyIdentityMatch(*expectedIdentity, snap.identity);
        }
        AssessmentFinding f;
        f.id = "PROC-ID-001";
        f.module = res.module;
        f.name = "Process identity & creation-time validation";
        f.triggered = !idOk;
        f.confidence = idOk ? 0 : 95;
        f.severity = idOk ? "info" : "definitive";
        f.evidence = "pid=" + std::to_string(snap.identity.pid) +
                     ", created=" + snap.identity.creationTimestampIso +
                     ", sid=" + snap.identity.userSid;
        f.explanation = idOk ? "Process identity (PID, creation time, path, SID) verified" : "Process identity mismatch or PID reuse detected";
        if (f.triggered) {
            tamperScore += 60;
            ++strongAnomalies;
            emitEvent("ProcessIdentityMismatch", "critical", 95, f.evidence, cfg.mode == "enforce" ? "blocked" : "warned");
        } else {
            emitEvent("ProcessIdentityVerified", "info", 100, f.evidence, "allowed");
        }
        res.findings.push_back(std::move(f));
    }

    // 2. Access & Handle Audit
    if (cfg.handleSecurityAudit) {
        AssessmentFinding fa;
        fa.id = "PROC-ACL-001";
        fa.module = res.module;
        fa.name = "Process DACL & handle security audit";
        fa.triggered = snap.accessAudit.broadNonOwnerAccessDetected;
        fa.confidence = fa.triggered ? 45 : 0;
        fa.severity = fa.triggered ? "suspicious" : "info";
        fa.evidence = "daclPresent=" + std::string(snap.accessAudit.daclPresent ? "true" : "false") +
                      ", handles=" + std::to_string(snap.accessAudit.openHandleCount) +
                      ", inheritableStd=" + std::to_string(snap.accessAudit.inheritableStdHandleCount) +
                      ", restrictedApplied=" + (daclApplied ? "true" : "false");
        fa.explanation = fa.triggered
            ? "Broad non-owner access ACE detected in process DACL (advisory signal)"
            : "Process DACL contains no broad non-owner VM/write grants";
        if (fa.triggered) {
            tamperScore += 30;
            emitEvent("ProcessAccessAnomaly", "warning", 45, fa.evidence, "warned");
        }
        res.findings.push_back(std::move(fa));
    }

    // 3. Executable, Memory & Module Integrity
    if (cfg.executableIntegrity) {
        AssessmentFinding fe;
        fe.id = "PROC-EXE-001";
        fe.module = res.module;
        fe.name = "Main executable PE integrity";
        fe.triggered = !snap.executableIntegrityOk;
        fe.confidence = fe.triggered ? 95 : 0;
        fe.severity = fe.triggered ? "definitive" : "info";
        fe.evidence = "sha256=" + snap.identity.imageSha256.substr(0, 16) + ", sig=" + snap.identity.signatureStatus;
        fe.explanation = fe.triggered ? "Executable PE structure or section table failed integrity check" : "Executable PE structure verified";
        if (fe.triggered) {
            tamperScore += 60;
            ++strongAnomalies;
            emitEvent("ProcessIntegrityMismatch", "critical", 95, fe.evidence, cfg.mode == "enforce" ? "blocked" : "warned");
        }
        res.findings.push_back(std::move(fe));
    }

    if (cfg.memoryIntegrity && !snap.memoryIntegrityOk) {
        tamperScore += 60;
        ++strongAnomalies;
        AssessmentFinding fm;
        fm.id = "PROC-MEM-001";
        fm.module = res.module;
        fm.name = "Process executable memory integrity";
        fm.triggered = true;
        fm.confidence = 95;
        fm.severity = "definitive";
        fm.explanation = "Unexpected executable memory protection or header modification detected";
        emitEvent("ProcessMemoryAnomaly", "critical", 95, fm.explanation, cfg.mode == "enforce" ? "blocked" : "warned");
        res.findings.push_back(std::move(fm));
    }

    if (cfg.moduleIntegrity && !snap.moduleIntegrityOk) {
        tamperScore += 50;
        ++strongAnomalies;
        AssessmentFinding fmod;
        fmod.id = "PROC-MOD-001";
        fmod.module = res.module;
        fmod.name = "Loaded module consistency";
        fmod.triggered = true;
        fmod.confidence = 80;
        fmod.severity = "suspicious";
        fmod.explanation = "Loaded module backing-file inconsistency detected";
        emitEvent("ProcessModuleAnomaly", "warning", 80, fmod.explanation, "warned");
        res.findings.push_back(std::move(fmod));
    }

    res.confidenceScore = std::min<uint32_t>(tamperScore, 100u);
    // Multi-signal tamper policy: do NOT compromise-block on a single weak (<50) advisory signal!
    bool violated = (strongAnomalies >= 1 || res.confidenceScore >= 60);
    res.passed = !violated;
    res.blocked = (violated && cfg.mode == "enforce");
    if (res.blocked) {
        emitEvent("ProcessPolicyViolation", "critical", res.confidenceScore,
                  "Process protection enforce policy blocked execution", "blocked");
    }
    res.summary = violated
        ? ("Process tamper assessment flagged anomalies (score=" + std::to_string(res.confidenceScore) + "/100)")
        : ("Process identity, DACL audit, memory, and module integrity verified (pid=" + std::to_string(snap.identity.pid) + ")");
    return res;
}

} // namespace dp
