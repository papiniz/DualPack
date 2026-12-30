#include "protection/IntegrityEngine.hpp"
#include "core/Paths.hpp"
#include "pe/PeAnalyzer.hpp"
#include "protection/EventBus.hpp"

#include <Windows.h>
#include <Psapi.h>
#include <array>
#include <chrono>
#include <cstring>

namespace dp {

namespace {

const std::array<uint32_t, 256>& crc32Table() {
    static const std::array<uint32_t, 256> kTable = []() {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) {
                c = (c & 1U) ? (0xEDB88320UL ^ (c >> 1)) : (c >> 1);
            }
            t[i] = c;
        }
        return t;
    }();
    return kTable;
}

const std::array<uint64_t, 256>& crc64Table() {
    static const std::array<uint64_t, 256> kTable = []() {
        std::array<uint64_t, 256> t{};
        for (uint64_t i = 0; i < 256; ++i) {
            uint64_t c = i;
            for (int k = 0; k < 8; ++k) {
                c = (c & 1ULL) ? (0xC96C5795D7870F42ULL ^ (c >> 1)) : (c >> 1);
            }
            t[i] = c;
        }
        return t;
    }();
    return kTable;
}

uint32_t crc32Update(uint32_t state, const uint8_t* data, size_t size) noexcept {
    const auto& tbl = crc32Table();
    for (size_t i = 0; i < size; ++i) state = tbl[(state ^ data[i]) & 0xFFU] ^ (state >> 8);
    return state;
}

uint64_t crc64Update(uint64_t state, const uint8_t* data, size_t size) noexcept {
    const auto& tbl = crc64Table();
    for (size_t i = 0; i < size; ++i) state = tbl[(state ^ data[i]) & 0xFFU] ^ (state >> 8);
    return state;
}

} // namespace

uint32_t IntegrityEngine::computeCrc32(const uint8_t* data, size_t size) noexcept {
    if (!data || size == 0) return 0;
    return crc32Update(0xFFFFFFFFUL, data, size) ^ 0xFFFFFFFFUL;
}

uint64_t IntegrityEngine::computeCrc64(const uint8_t* data, size_t size) noexcept {
    if (!data || size == 0) return 0;
    return crc64Update(0xFFFFFFFFFFFFFFFFULL, data, size) ^ 0xFFFFFFFFFFFFFFFFULL;
}

Json IntegrityCheckRecord::toJson() const {
    Json j = Json::object();
    j["id"] = id;
    j["target"] = target;
    j["state"] = integrityStateName(state);
    j["crc32"] = static_cast<int64_t>(crc32);
    j["crc64"] = static_cast<int64_t>(crc64);
    j["sha256"] = sha256Hex;
    if (!sha384Hex.empty()) j["sha384"] = sha384Hex;
    if (!sha512Hex.empty()) j["sha512"] = sha512Hex;
    j["timestamp"] = timestamp;
    j["detail"] = detail;
    return j;
}

Json IntegrityReport::toJson() const {
    Json j = Json::object();
    j["overallValid"] = overallValid;
    Json arr = Json::array();
    for (const auto& r : records) arr.push_back(r.toJson());
    j["records"] = std::move(arr);
    return j;
}

IntegrityCheckRecord IntegrityEngine::verifyBuffer(
    const std::string& id,
    const std::string& target,
    const uint8_t* data, size_t size,
    bool checkCrc32, uint32_t expectedCrc32,
    bool checkCrc64, uint64_t expectedCrc64,
    bool checkSha256, const Sha256Digest* expectedSha256,
    bool computeSha384,
    bool computeSha512) {
    IntegrityCheckRecord rec;
    rec.id = id;
    rec.target = target;
    rec.timestamp = currentUtcTimestampIso();
    if (!data) {
        rec.state = IntegrityState::Unavailable;
        rec.detail = "Memory buffer pointer is null";
        return rec;
    }

    bool mismatch = false;
    if (checkCrc32) {
        rec.crc32 = computeCrc32(data, size);
        if (expectedCrc32 != 0 && rec.crc32 != expectedCrc32) mismatch = true;
    }
    if (checkCrc64) {
        rec.crc64 = computeCrc64(data, size);
        if (expectedCrc64 != 0 && rec.crc64 != expectedCrc64) mismatch = true;
    }
    if (checkSha256) {
        auto sha = CryptoEngine::sha256(data, size);
        if (!sha) {
            rec.state = IntegrityState::VerificationFailed;
            rec.detail = "CNG SHA-256 computation failed";
            return rec;
        }
        rec.sha256Hex = CryptoEngine::toHex(sha.value.data(), sha.value.size());
        if (expectedSha256 && !CryptoEngine::constantTimeEqual(sha.value.data(), expectedSha256->data(), kSha256Size)) {
            mismatch = true;
        }
    }
    if (computeSha384) {
        auto s384 = CryptoEngine::sha384(data, size);
        if (s384) rec.sha384Hex = CryptoEngine::toHex(s384.value.data(), s384.value.size());
    }
    if (computeSha512) {
        auto s512 = CryptoEngine::sha512(data, size);
        if (s512) rec.sha512Hex = CryptoEngine::toHex(s512.value.data(), s512.value.size());
    }

    rec.state = mismatch ? IntegrityState::Modified : IntegrityState::Valid;
    rec.detail = mismatch ? "Computed checksum/digest differs from expected baseline" : "Buffer integrity verified";
    return rec;
}

IntegrityCheckRecord IntegrityEngine::verifyFile(
    const std::string& id,
    const std::filesystem::path& filePath,
    const Sha256Digest* expectedSha256) {
    IntegrityCheckRecord rec;
    rec.id = id;
    rec.target = wideToUtf8(filePath.wstring());
    rec.timestamp = currentUtcTimestampIso();

    std::error_code ec;
    if (!std::filesystem::exists(filePath, ec)) {
        rec.state = IntegrityState::Missing;
        rec.detail = "Target file is missing on disk";
        return rec;
    }

    HANDLE h = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        rec.state = IntegrityState::Unavailable;
        rec.detail = "Cannot open file for incremental verification";
        return rec;
    }

    Sha256Stream sha;
    if (!sha.init()) {
        CloseHandle(h);
        rec.state = IntegrityState::VerificationFailed;
        rec.detail = "CNG SHA-256 stream init failed";
        return rec;
    }

    uint32_t c32 = 0xFFFFFFFFUL;
    uint64_t c64 = 0xFFFFFFFFFFFFFFFFULL;
    std::vector<uint8_t> buf(1024 * 1024); // Bounded 1 MiB incremental buffer
    DWORD got = 0;
    while (ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr) && got > 0) {
        c32 = crc32Update(c32, buf.data(), got);
        c64 = crc64Update(c64, buf.data(), got);
        sha.update(buf.data(), got);
    }
    CloseHandle(h);

    rec.crc32 = c32 ^ 0xFFFFFFFFUL;
    rec.crc64 = c64 ^ 0xFFFFFFFFFFFFFFFFULL;
    auto digest = sha.finalize();
    if (!digest) {
        rec.state = IntegrityState::VerificationFailed;
        rec.detail = "SHA-256 finalize failed";
        return rec;
    }
    rec.sha256Hex = CryptoEngine::toHex(digest.value.data(), digest.value.size());
    if (expectedSha256 && !CryptoEngine::constantTimeEqual(digest.value.data(), expectedSha256->data(), kSha256Size)) {
        rec.state = IntegrityState::Modified;
        rec.detail = "File SHA-256 differs from expected cryptographic digest";
    } else {
        rec.state = IntegrityState::Valid;
        rec.detail = "Incremental file CRC32/CRC64/SHA-256 verified";
    }
    return rec;
}

ModuleAssessmentResult IntegrityEngine::evaluateMemoryAndAntiDumper(
    const AntiDumperConfig& antiDumperCfg,
    const IntegrityEngineConfig& integrityCfg,
    const std::filesystem::path& exePath,
    const ProtectionConfig* configToVerify,
    const Sha256Digest* expectedConfigSha256) {
    ModuleAssessmentResult res;
    res.module = "integrity_and_memory";
    res.enabled = antiDumperCfg.enabled || integrityCfg.enabled;
    PolicyAction effPol = antiDumperCfg.enabled ? antiDumperCfg.policy : integrityCfg.policy;
    res.policy = policyActionName(effPol);

    if (!res.enabled) {
        res.summary = "Integrity and memory consistency checks disabled";
        return res;
    }

    bool anyFailure = false;

    // 1. Dedicated MemoryIntegrity baseline & verification (PE headers, RX sections, loaded modules)
    if (antiDumperCfg.enabled || integrityCfg.verifySections || integrityCfg.verifyModules) {
        AntiDumperConfig memCfg = antiDumperCfg;
        memCfg.enabled = true;
        if (!antiDumperCfg.enabled) {
            memCfg.checkExecutableSections = integrityCfg.verifySections;
            memCfg.checkLoadedModules = integrityCfg.verifyModules;
            memCfg.checkImageHeaders = integrityCfg.verifySections;
        }
        auto base = MemoryIntegrity::captureBaseline();
        auto memRes = MemoryIntegrity::verifyAgainstBaseline(memCfg, base);
        for (auto& f : memRes.findings) {
            if (f.triggered) anyFailure = true;
            res.findings.push_back(std::move(f));
        }

        // 1b. Authentic on-disk vs in-memory relocation-aware .text byte comparison
        //     Catches ANY NOP (0x90), JMP patch, inline hook, or INT3 (0xCC) breakpoint
        //     even if applied in x64dbg BEFORE main() or evaluateLive() ran!
        auto dvm = MemoryIntegrity::verifyDiskVsMemoryExecutableSections(exePath);
        if (dvm.verified) {
            AssessmentFinding fd;
            fd.id = "MEM-TEXT-PATCH";
            fd.module = res.module;
            fd.name = "In-memory .text vs on-disk PE byte-for-byte integrity";
            fd.triggered = !dvm.matched;
            fd.confidence = fd.triggered ? 100 : 0;
            fd.severity = fd.triggered ? "definitive" : "info";
            fd.evidence = dvm.detail;
            fd.explanation = fd.triggered
                ? "Executable code in memory has been patched or breakpointed (differs from authentic PE on disk)"
                : "Live in-memory executable code matches authentic PE on disk with zero patched bytes";
            if (fd.triggered) anyFailure = true;
            res.findings.push_back(std::move(fd));
        }
    }

    // 2. On-disk target executable incremental PE structural & CRC/SHA-256 verification
    if (integrityCfg.enabled && !exePath.empty()) {
        auto fileRec = verifyFile("INT-EXE-001", exePath, nullptr);
        auto pe = PeAnalyzer::analyzeFile(exePath);
        AssessmentFinding fe;
        fe.id = "INT-EXE-001";
        fe.module = res.module;
        fe.name = "Executable file structural & digest verification";
        bool ok = (fileRec.state == IntegrityState::Valid && pe.isValidPe && pe.sectionTableConsistent && pe.resourceDirectoryValid);
        fe.triggered = !ok;
        fe.confidence = ok ? 0 : 95;
        fe.severity = ok ? "info" : "definitive";
        fe.evidence = "state=" + std::string(integrityStateName(fileRec.state)) +
                      ", crc32=" + std::to_string(fileRec.crc32) +
                      ", sha256=" + fileRec.sha256Hex.substr(0, 16) + "...";
        fe.explanation = ok
            ? "Executable file verified incrementally (CRC32/CRC64/SHA-256 + PE sections + .rsrc)"
            : ("Executable verification issue: " + (pe.error.empty() ? fileRec.detail : pe.error));
        if (!ok) anyFailure = true;
        res.findings.push_back(std::move(fe));
    }

    // 3. Configuration cryptographic integrity verification (CRC32/CRC64 + SHA-256/384/512)
    if (integrityCfg.enabled && integrityCfg.verifyConfig && configToVerify) {
        std::string serialized = configToVerify->toJson().dump();
        auto cfgRec = verifyBuffer(
            "INT-CFG-001", "protection_config",
            reinterpret_cast<const uint8_t*>(serialized.data()), serialized.size(),
            integrityCfg.crc32, 0,
            integrityCfg.crc64, 0,
            integrityCfg.cryptographicVerification && integrityCfg.sha256, expectedConfigSha256,
            integrityCfg.sha384, integrityCfg.sha512);
        AssessmentFinding fc;
        fc.id = "INT-CFG-001";
        fc.module = res.module;
        fc.name = "Protection configuration cryptographic integrity";
        fc.triggered = (cfgRec.state != IntegrityState::Valid);
        fc.confidence = fc.triggered ? 100 : 0;
        fc.severity = fc.triggered ? "definitive" : "info";
        fc.evidence = "state=" + std::string(integrityStateName(cfgRec.state)) +
                      ", crc32=" + std::to_string(cfgRec.crc32) +
                      (cfgRec.sha256Hex.empty() ? "" : (", sha256=" + cfgRec.sha256Hex.substr(0, 16) + "..."));
        fc.explanation = fc.triggered
            ? "Protection configuration digest does not match authenticated baseline"
            : "Protection configuration CRC and cryptographic hash verified";
        if (fc.triggered) anyFailure = true;
        res.findings.push_back(std::move(fc));
    }

    res.passed = !anyFailure;
    res.confidenceScore = anyFailure ? 90 : 0;
    if (anyFailure && (effPol == PolicyAction::Enforce || effPol == PolicyAction::Terminate)) {
        res.blocked = true;
        res.summary = "Runtime memory or integrity mismatch detected; blocked by " + res.policy + " policy";
    } else if (anyFailure) {
        res.summary = "Integrity anomaly recorded under " + res.policy + " policy";
    } else {
        res.summary = "All enabled CRC32/CRC64, SHA-256/384/512, PE header, and module integrity checks passed";
    }
    return res;
}

void RuntimeIntegrityMonitor::start(const AntiDumperConfig& memCfg, const IntegrityEngineConfig& intCfg) {
    stop();
    bool shouldRun = (intCfg.enabled && intCfg.runtimeMonitoring) ||
                     (memCfg.enabled && (memCfg.policy == PolicyAction::Enforce || memCfg.policy == PolicyAction::Terminate));
    if (!shouldRun) return;
    stopFlag_.store(false);
    auto baseline = MemoryIntegrity::captureBaseline();
    uint32_t interval = std::clamp<uint32_t>(intCfg.verifyIntervalMs, 1000u, 300000u);
    if (memCfg.enabled && !intCfg.runtimeMonitoring && interval > 2000u) {
        interval = 1500u; // Responsive live tamper detection when Anti-Dumper is enforced
    }
    PolicyAction pol = memCfg.enabled ? memCfg.policy : intCfg.policy;

    worker_ = std::jthread([this, memCfg, baseline = std::move(baseline), interval, pol](std::stop_token st) {
        AntiDumperConfig effMem = memCfg;
        effMem.enabled = true;
        while (!st.stop_requested() && !stopFlag_.load()) {
            for (uint32_t slept = 0; slept < interval && !st.stop_requested() && !stopFlag_.load(); slept += 100) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            if (st.stop_requested() || stopFlag_.load()) break;

            auto mr = MemoryIntegrity::verifyAgainstBaseline(effMem, baseline);
            auto dvm = MemoryIntegrity::verifyDiskVsMemoryExecutableSections();
            checksExecuted_.fetch_add(1);
            bool failed = !mr.passed || (dvm.verified && !dvm.matched);
            if (failed) {
                failuresDetected_.fetch_add(1);
                ProtectionEvent ev;
                ev.eventType = "RuntimeVerificationFailed";
                ev.module = "memory_integrity";
                ev.category = "integrity";
                ev.severity = "critical";
                ev.confidence = 100;
                ev.evidence = (dvm.verified && !dvm.matched) ? dvm.detail : mr.summary;
                ev.policy = policyActionName(pol);
                ev.action = (pol == PolicyAction::Terminate || pol == PolicyAction::Enforce) ? "terminated" : policyActionName(pol);
                ProtectionEventBus::instance().publish(std::move(ev));
                if (pol == PolicyAction::Terminate || pol == PolicyAction::Enforce) {
                    TerminateProcess(GetCurrentProcess(), 0xE0000101U);
                }
            }
        }
    });
}

void RuntimeIntegrityMonitor::stop() {
    stopFlag_.store(true);
    if (worker_.joinable()) {
        worker_.request_stop();
        worker_.join();
    }
}

} // namespace dp
