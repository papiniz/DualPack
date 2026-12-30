#include "protection/DriverIdentity.hpp"
#include "core/Paths.hpp"
#include "pe/PeAnalyzer.hpp"

#include <Windows.h>
#include <Psapi.h>
#include <algorithm>
#include <set>

#pragma comment(lib, "psapi.lib")

namespace dp {

namespace {

std::filesystem::path normalizeDriverPath(const std::wstring& raw) {
    if (raw.empty()) return {};
    std::wstring s = raw;
    auto startsWithI = [](const std::wstring& a, const std::wstring& prefix) {
        if (a.size() < prefix.size()) return false;
        return _wcsnicmp(a.c_str(), prefix.c_str(), prefix.size()) == 0;
    };
    wchar_t winDir[MAX_PATH]{};
    GetWindowsDirectoryW(winDir, MAX_PATH);
    std::wstring wRoot(winDir);

    if (startsWithI(s, L"\\SystemRoot\\")) {
        s = wRoot + L"\\" + s.substr(12);
    } else if (startsWithI(s, L"\\??\\")) {
        s = s.substr(4);
    } else if (startsWithI(s, L"System32\\")) {
        s = wRoot + L"\\" + s;
    }
    return std::filesystem::path(s);
}

} // namespace

Json DriverInspectionResult::toJson() const {
    Json j = Json::object();
    j["filePath"] = wideToUtf8(filePath.wstring());
    j["detectionMethod"] = detectionMethod;
    j["verificationStatus"] = verificationStatus;
    j["confidenceLevel"] = static_cast<int64_t>(confidenceLevel);
    Json arr = Json::array();
    for (const auto& id : matchedMarkerIds) arr.push_back(id);
    j["matchedMarkerIds"] = std::move(arr);
    j["evidence"] = evidence;
    j["timestamp"] = timestamp;
    j["isValidPe"] = isValidPe;
    j["architecture"] = architecture;
    return j;
}

DriverInspectionResult DriverIdentity::inspectBinaryFile(
    const std::filesystem::path& filePath,
    const BinarySignatureDatabase& db,
    uint32_t minIndependentEvidence) {
    DriverInspectionResult r;
    r.filePath = filePath;
    r.detectionMethod = "pe_structure_and_binary_signature_scan";
    r.timestamp = currentUtcTimestampIso();

    std::error_code ec;
    if (!std::filesystem::exists(filePath, ec)) {
        r.verificationStatus = "missing";
        r.evidence = "File does not exist on disk";
        return r;
    }

    auto bytes = readFileBytes(filePath);
    if (!bytes) {
        r.verificationStatus = "unknown";
        r.evidence = "Cannot read binary: " + bytes.error;
        return r;
    }

    auto pe = PeAnalyzer::analyzeBuffer(bytes.value.data(), bytes.value.size());
    r.isValidPe = pe.isValidPe;
    r.architecture = pe.architecture;

    // Match all binary marker entries regardless of filename or SHA-256
    auto matches = db.matchBytes(bytes.value.data(), bytes.value.size());
    uint32_t totalConf = 0;
    std::string ev;
    for (const auto* m : matches) {
        r.matchedMarkerIds.push_back(m->signatureId);
        totalConf += m->confidence;
        if (!ev.empty()) ev += "; ";
        ev += m->signatureId + " (" + m->verificationStatus + ")";
    }

    r.confidenceLevel = std::min<uint32_t>(totalConf, 100u);
    if (matches.empty()) {
        r.verificationStatus = "unknown";
        r.evidence = "No database markers matched; classified as unknown (never assumed malicious or trusted)";
    } else if (matches.size() >= minIndependentEvidence) {
        r.verificationStatus = "confirmed_match";
        r.evidence = "Matched " + std::to_string(matches.size()) + " independent markers: " + ev;
    } else {
        r.verificationStatus = "partial_evidence";
        r.evidence = "Matched only " + std::to_string(matches.size()) + " marker(s) (< required " +
                     std::to_string(minIndependentEvidence) + "): " + ev;
    }
    return r;
}

ModuleAssessmentResult DriverIdentity::evaluateLive(const VmHardenedLoaderConfig& cfg) {
    ModuleAssessmentResult res;
    res.module = "vmhardenedloader";
    res.enabled = cfg.enabled;
    res.policy = policyActionName(cfg.policy);

    if (!cfg.enabled) {
        res.summary = "VMHardenedLoader verification disabled by configuration";
        return res;
    }

    BinarySignatureDatabase db;
    if (!cfg.signatureDbPath.empty()) {
        auto loaded = BinarySignatureDatabase::loadFromFile(utf8ToWide(cfg.signatureDbPath));
        if (!loaded) {
            res.passed = false;
            res.blocked = (cfg.policy == PolicyAction::Enforce);
            res.summary = "Failed loading custom signature DB: " + loaded.error;
            AssessmentFinding f;
            f.id = "VML-DB-ERR";
            f.module = "vmhardenedloader";
            f.name = "Signature database load";
            f.triggered = true;
            f.confidence = 100;
            f.severity = "error";
            f.explanation = loaded.error;
            f.evidence = cfg.signatureDbPath;
            res.findings.push_back(std::move(f));
            return res;
        }
        db = std::move(loaded.value);
    } else {
        db = BinarySignatureDatabase::loadBuiltinVerified();
    }

    uint32_t totalEvidenceCount = 0;
    uint32_t maxConfidence = 0;

    // 1. Scan HKLM\SYSTEM\CurrentControlSet\Services\*\Parameters for DynDataDirectory (service-name-independent!)
    if (cfg.scanServicesRegistry) {
        HKEY hServices = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ | KEY_WOW64_64KEY, &hServices) == ERROR_SUCCESS) {
            wchar_t svcName[256]{};
            for (DWORD idx = 0; ; ++idx) {
                DWORD nameLen = static_cast<DWORD>(std::size(svcName));
                if (RegEnumKeyExW(hServices, idx, svcName, &nameLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
                    break;
                }
                std::wstring paramsSub = std::wstring(svcName) + L"\\Parameters";
                HKEY hParams = nullptr;
                if (RegOpenKeyExW(hServices, paramsSub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hParams) == ERROR_SUCCESS) {
                    wchar_t dirBuf[512]{};
                    DWORD cb = sizeof(dirBuf) - sizeof(wchar_t);
                    DWORD type = 0;
                    if (RegQueryValueExW(hParams, L"DynDataDirectory", nullptr, &type, reinterpret_cast<LPBYTE>(dirBuf), &cb) == ERROR_SUCCESS &&
                        (type == REG_SZ || type == REG_EXPAND_SZ)) {
                        ++totalEvidenceCount;
                        maxConfidence = std::max<uint32_t>(maxConfidence, 50);
                        AssessmentFinding f;
                        f.id = "VMLOADER-REG-001";
                        f.module = "vmhardenedloader";
                        f.name = "Service DynDataDirectory parameter";
                        f.triggered = true;
                        f.confidence = 50;
                        f.severity = "suspicious";
                        f.evidence = "service=" + wideToUtf8(svcName) + ", DynDataDirectory=" + wideToUtf8(dirBuf);
                        f.explanation = "Kernel service configures DynDataDirectory used by VMHardenedLoader";
                        res.findings.push_back(std::move(f));

                        // Inspect companion dyndata.bin inside DynDataDirectory if present
                        std::filesystem::path dynPath = std::filesystem::path(dirBuf) / L"dyndata.bin";
                        std::error_code ec;
                        if (std::filesystem::exists(dynPath, ec)) {
                            auto dynRes = inspectBinaryFile(dynPath, db, 1);
                            if (!dynRes.matchedMarkerIds.empty()) {
                                ++totalEvidenceCount;
                                maxConfidence = std::min<uint32_t>(maxConfidence + dynRes.confidenceLevel, 100u);
                                AssessmentFinding fd;
                                fd.id = dynRes.matchedMarkerIds[0];
                                fd.module = "vmhardenedloader";
                                fd.name = "dyndata.bin signature match";
                                fd.triggered = true;
                                fd.confidence = dynRes.confidenceLevel;
                                fd.severity = "suspicious";
                                fd.evidence = dynRes.evidence;
                                fd.explanation = "Matched verified dyndata.bin binary header alongside service DynDataDirectory";
                                res.findings.push_back(std::move(fd));
                            }
                        }
                    }
                    RegCloseKey(hParams);
                }
            }
            RegCloseKey(hServices);
        }
    }

    // 2. Enumerate loaded kernel drivers (EnumDeviceDrivers) and inspect non-Microsoft drivers if readable
    if (cfg.scanLoadedDrivers) {
        std::vector<LPVOID> drivers(1024);
        DWORD needed = 0;
        if (EnumDeviceDrivers(drivers.data(), static_cast<DWORD>(drivers.size() * sizeof(LPVOID)), &needed) && needed > 0) {
            size_t count = std::min<size_t>(drivers.size(), needed / sizeof(LPVOID));
            wchar_t drvPathBuf[MAX_PATH * 2]{};
            for (size_t i = 0; i < count; ++i) {
                if (GetDeviceDriverFileNameW(drivers[i], drvPathBuf, static_cast<DWORD>(std::size(drvPathBuf))) > 0) {
                    auto p = normalizeDriverPath(drvPathBuf);
                    // Only inspect drivers outside standard inbox OS core unless small (< 512 KiB) to stay fast (<20ms)
                    std::error_code ec;
                    auto sz = std::filesystem::file_size(p, ec);
                    if (ec || sz == 0 || sz > 512 * 1024) continue;
                    // Quick inspect against verified binary markers (filename-independent)
                    auto dr = inspectBinaryFile(p, db, cfg.minIndependentEvidence);
                    if (dr.verificationStatus == "confirmed_match") {
                        totalEvidenceCount += static_cast<uint32_t>(dr.matchedMarkerIds.size());
                        maxConfidence = std::max<uint32_t>(maxConfidence, dr.confidenceLevel);
                        AssessmentFinding f;
                        f.id = dr.matchedMarkerIds.front();
                        f.module = "vmhardenedloader";
                        f.name = "Loaded kernel driver binary marker match";
                        f.triggered = true;
                        f.confidence = dr.confidenceLevel;
                        f.severity = "definitive";
                        f.evidence = wideToUtf8(p.wstring()) + " -> " + dr.evidence;
                        f.explanation = "Loaded kernel driver matched multiple independent VMHardenedLoader binary markers";
                        res.findings.push_back(std::move(f));
                    }
                }
            }
        }
    }

    res.confidenceScore = maxConfidence;
    if (totalEvidenceCount >= cfg.minIndependentEvidence) {
        res.passed = false;
        res.blocked = (cfg.policy == PolicyAction::Enforce);
        res.summary = "VMHardenedLoader confirmed by " + std::to_string(totalEvidenceCount) +
                      " independent evidence items (confidence=" + std::to_string(res.confidenceScore) + "/100)";
    } else {
        res.passed = true;
        res.summary = totalEvidenceCount == 0
            ? "No VMHardenedLoader artifacts detected"
            : ("Partial evidence only (" + std::to_string(totalEvidenceCount) + " < required " +
               std::to_string(cfg.minIndependentEvidence) + "); not flagged as definitive");
    }
    return res;
}

} // namespace dp
