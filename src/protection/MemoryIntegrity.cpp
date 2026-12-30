#include "protection/MemoryIntegrity.hpp"
#include "core/Paths.hpp"
#include "protection/IntegrityEngine.hpp"

#include <Windows.h>
#include <Psapi.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <iomanip>
#include <sstream>

namespace dp {

namespace {

std::string lowerCopy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool isWritablePageProtect(DWORD prot) {
    DWORD base = prot & 0xFFU;
    return base == PAGE_READWRITE || base == PAGE_WRITECOPY ||
           base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

} // namespace

MemoryIntegrityBaseline MemoryIntegrity::captureBaseline() {
    MemoryIntegrityBaseline b;
    b.capturedAt = currentUtcTimestampIso();

    HMODULE hSelf = GetModuleHandleW(nullptr);
    if (!hSelf) return b;

    const auto* base = reinterpret_cast<const uint8_t*>(hSelf);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew >= 4096) return b;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return b;

    b.imageBase = reinterpret_cast<uintptr_t>(base);
    b.sizeOfImage = nt->OptionalHeader.SizeOfImage;

    const auto* secs = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if ((secs[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
            !(secs[i].Characteristics & IMAGE_SCN_MEM_WRITE) &&
            secs[i].Misc.VirtualSize > 0) {
            SectionBaseline sb;
            char name[9]{};
            std::memcpy(name, secs[i].Name, 8);
            sb.name = name;
            sb.virtualAddress = secs[i].VirtualAddress;
            sb.virtualSize = secs[i].Misc.VirtualSize;
            sb.characteristics = secs[i].Characteristics;

            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(base + sb.virtualAddress, &mbi, sizeof(mbi)) == sizeof(mbi)) {
                sb.initialProtect = mbi.Protect;
            }
            size_t span = std::min<size_t>(sb.virtualSize, 4 * 1024 * 1024);
            sb.crc32 = IntegrityEngine::computeCrc32(base + sb.virtualAddress, span);
            sb.crc64 = IntegrityEngine::computeCrc64(base + sb.virtualAddress, span);
            b.executableSections.push_back(std::move(sb));
        }
    }

    std::vector<HMODULE> mods(512);
    DWORD needed = 0;
    if (EnumProcessModules(GetCurrentProcess(), mods.data(), static_cast<DWORD>(mods.size() * sizeof(HMODULE)), &needed)) {
        size_t count = std::min<size_t>(mods.size(), needed / sizeof(HMODULE));
        wchar_t pathBuf[MAX_PATH * 2]{};
        for (size_t i = 0; i < count; ++i) {
            if (GetModuleFileNameExW(GetCurrentProcess(), mods[i], pathBuf, static_cast<DWORD>(std::size(pathBuf))) > 0) {
                b.baselineModules.insert(lowerCopy(wideToUtf8(pathBuf)));
            }
        }
    }

    b.valid = true;
    return b;
}

ModuleAssessmentResult MemoryIntegrity::verifyAgainstBaseline(
    const AntiDumperConfig& cfg,
    const MemoryIntegrityBaseline& baseline) {
    ModuleAssessmentResult res;
    res.module = "memory_integrity";
    res.enabled = cfg.enabled;
    res.policy = policyActionName(cfg.policy);

    if (!cfg.enabled) {
        res.summary = "Memory integrity verification disabled";
        return res;
    }
    if (!baseline.valid) {
        res.passed = false;
        res.confidenceScore = 80;
        res.summary = "Memory integrity baseline was not captured cleanly";
        return res;
    }

    const auto* base = reinterpret_cast<const uint8_t*>(baseline.imageBase);
    bool anomaly = false;

    if (cfg.checkImageHeaders) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        bool hdrOk = (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 && dos->e_lfanew < 4096);
        if (hdrOk) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
            hdrOk = (nt->Signature == IMAGE_NT_SIGNATURE && nt->OptionalHeader.SizeOfImage == baseline.sizeOfImage);
        }
        AssessmentFinding fh;
        fh.id = "MEM-PE-001";
        fh.module = res.module;
        fh.name = "Loaded image PE header invariant";
        fh.triggered = !hdrOk;
        fh.confidence = hdrOk ? 0 : 95;
        fh.severity = hdrOk ? "info" : "definitive";
        fh.evidence = std::string("sizeOfImage=") + std::to_string(baseline.sizeOfImage);
        fh.explanation = hdrOk
            ? "Loaded PE DOS/NT headers match captured baseline"
            : "Loaded PE headers were modified or erased in memory";
        if (fh.triggered) anomaly = true;
        res.findings.push_back(std::move(fh));
    }

    if (cfg.checkExecutableSections) {
        for (const auto& sb : baseline.executableSections) {
            MEMORY_BASIC_INFORMATION mbi{};
            bool protOk = true;
            DWORD curProt = 0;
            if (VirtualQuery(base + sb.virtualAddress, &mbi, sizeof(mbi)) == sizeof(mbi)) {
                curProt = mbi.Protect;
                if (isWritablePageProtect(curProt)) protOk = false;
            }
            size_t span = std::min<size_t>(sb.virtualSize, 4 * 1024 * 1024);
            uint32_t curCrc32 = IntegrityEngine::computeCrc32(base + sb.virtualAddress, span);
            uint64_t curCrc64 = IntegrityEngine::computeCrc64(base + sb.virtualAddress, span);
            bool bytesOk = (curCrc32 == sb.crc32 && curCrc64 == sb.crc64);

            AssessmentFinding fs;
            fs.id = "MEM-SEC-" + sb.name;
            fs.module = res.module;
            fs.name = "Executable section " + sb.name + " integrity & page protection";
            fs.triggered = !(protOk && bytesOk);
            fs.confidence = fs.triggered ? 95 : 0;
            fs.severity = fs.triggered ? "definitive" : "info";
            fs.evidence = "protOk=" + std::string(protOk ? "true" : "false") +
                          ", bytesOk=" + std::string(bytesOk ? "true" : "false") +
                          ", curProt=" + std::to_string(curProt);
            fs.explanation = fs.triggered
                ? ("Executable section " + sb.name + " changed in memory or page protection became writable")
                : ("Executable section " + sb.name + " matches post-relocation baseline with RX protection");
            if (fs.triggered) anomaly = true;
            res.findings.push_back(std::move(fs));
        }
    }

    if (cfg.checkLoadedModules) {
        std::vector<HMODULE> mods(512);
        DWORD needed = 0;
        size_t missingCount = 0;
        size_t newModulesCount = 0;
        if (EnumProcessModules(GetCurrentProcess(), mods.data(), static_cast<DWORD>(mods.size() * sizeof(HMODULE)), &needed)) {
            size_t count = std::min<size_t>(mods.size(), needed / sizeof(HMODULE));
            wchar_t pathBuf[MAX_PATH * 2]{};
            for (size_t i = 0; i < count; ++i) {
                if (GetModuleFileNameExW(GetCurrentProcess(), mods[i], pathBuf, static_cast<DWORD>(std::size(pathBuf))) > 0) {
                    std::filesystem::path p(pathBuf);
                    std::error_code ec;
                    if (!std::filesystem::exists(p, ec)) ++missingCount;
                    std::string low = lowerCopy(wideToUtf8(pathBuf));
                    if (!baseline.baselineModules.count(low)) ++newModulesCount;
                }
            }
        }
        AssessmentFinding fm;
        fm.id = "MEM-MOD-DELTA";
        fm.module = res.module;
        fm.name = "Loaded module list backing-file consistency";
        fm.triggered = (missingCount > 0);
        fm.confidence = fm.triggered ? 80 : 0;
        fm.severity = fm.triggered ? "suspicious" : "info";
        fm.evidence = "missingBackingFiles=" + std::to_string(missingCount) +
                      ", dynamicallyLoadedSinceBaseline=" + std::to_string(newModulesCount);
        fm.explanation = fm.triggered
            ? "One or more loaded modules lack a backing file on disk"
            : "All loaded modules have valid backing files (normal delay-loaded Windows DLLs tolerated)";
        if (fm.triggered) anomaly = true;
        res.findings.push_back(std::move(fm));
    }

    res.passed = !anomaly;
    res.confidenceScore = anomaly ? 95 : 0;
    res.blocked = (anomaly && cfg.policy == PolicyAction::Enforce);
    res.summary = anomaly
        ? "In-memory PE header, section protection, or module integrity anomaly detected"
        : "In-memory PE headers, executable sections, and loaded modules match baseline";
    return res;
}

DiskVsMemoryResult MemoryIntegrity::compareSectionBytes(
    const std::string& sectionName,
    uint32_t sectionRva,
    const uint8_t* expectedBytes,
    const uint8_t* actualBytes,
    size_t size) {
    DiskVsMemoryResult r;
    if (!expectedBytes || !actualBytes || size == 0) {
        r.verified = false;
        r.matched = true;
        r.detail = "Invalid section buffer";
        return r;
    }
    r.verified = true;
    r.sectionsChecked = 1;
    r.bytesCompared = size;
    for (size_t i = 0; i < size; ++i) {
        if (expectedBytes[i] != actualBytes[i]) {
            if (r.mismatchCount == 0) {
                r.firstMismatchSection = sectionName;
                r.firstMismatchRva = sectionRva + static_cast<uint32_t>(i);
                r.expectedByte = expectedBytes[i];
                r.actualByte = actualBytes[i];
            }
            ++r.mismatchCount;
        }
    }
    r.matched = (r.mismatchCount == 0);
    if (!r.matched) {
        std::ostringstream oss;
        oss << "In-memory patch detected in " << sectionName
            << " at RVA 0x" << std::hex << std::uppercase << r.firstMismatchRva
            << " (expected 0x" << std::setw(2) << std::setfill('0') << static_cast<int>(r.expectedByte)
            << ", actual 0x" << std::setw(2) << std::setfill('0') << static_cast<int>(r.actualByte)
            << ", total modified bytes=" << std::dec << r.mismatchCount << ")";
        r.detail = oss.str();
    } else {
        r.detail = "Executable section " + sectionName + " matches authentic on-disk PE byte-for-byte";
    }
    return r;
}

DiskVsMemoryResult MemoryIntegrity::verifyDiskVsMemoryExecutableSections(
    const std::filesystem::path& exePath) {
    DiskVsMemoryResult total;

    HMODULE hSelf = GetModuleHandleW(nullptr);
    if (!hSelf) {
        total.detail = "GetModuleHandleW(nullptr) failed";
        return total;
    }

    std::filesystem::path diskPath;
    {
        wchar_t buf[MAX_PATH * 2]{};
        DWORD n = GetModuleFileNameW(hSelf, buf, static_cast<DWORD>(std::size(buf)));
        if (n > 0 && n < std::size(buf)) diskPath = buf;
    }
    if (diskPath.empty() && !exePath.empty()) {
        diskPath = exePath;
    }
    if (diskPath.empty()) {
        total.detail = "Could not resolve executable path on disk";
        return total;
    }

    auto diskBytesExp = readFileBytes(diskPath);
    if (!diskBytesExp || diskBytesExp.value.size() < sizeof(IMAGE_DOS_HEADER)) {
        total.detail = "Could not read executable from disk";
        return total;
    }
    const auto& disk = diskBytesExp.value;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(disk.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > disk.size()) {
        total.detail = "Invalid on-disk PE headers";
        return total;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(disk.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        total.detail = "Unsupported PE architecture (expected PE32+)";
        return total;
    }

    const WORD numSecs = nt->FileHeader.NumberOfSections;
    const auto* secs = IMAGE_FIRST_SECTION(nt);
    const size_t secTableEnd = static_cast<size_t>(reinterpret_cast<const uint8_t*>(secs + numSecs) - disk.data());
    if (secTableEnd > disk.size()) {
        total.detail = "Truncated PE section table";
        return total;
    }

    auto rvaToFileOffset = [&](uint32_t rva, size_t& outOff) -> bool {
        for (WORD i = 0; i < numSecs; ++i) {
            uint32_t va = secs[i].VirtualAddress;
            uint32_t span = std::max<uint32_t>(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
            if (rva >= va && rva < va + span) {
                uint32_t delta = rva - va;
                if (delta < secs[i].SizeOfRawData &&
                    static_cast<size_t>(secs[i].PointerToRawData) + delta < disk.size()) {
                    outOff = static_cast<size_t>(secs[i].PointerToRawData) + delta;
                    return true;
                }
            }
        }
        return false;
    };

    const auto* memBase = reinterpret_cast<const uint8_t*>(hSelf);
    const int64_t relocDelta = static_cast<int64_t>(reinterpret_cast<uintptr_t>(memBase)) -
                               static_cast<int64_t>(nt->OptionalHeader.ImageBase);

    // Pre-collect base relocations from on-disk .reloc directory
    struct RelocItem { uint32_t rva; uint16_t type; };
    std::vector<RelocItem> relocs;
    const auto& relDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (relocDelta != 0 && relDir.VirtualAddress != 0 && relDir.Size >= sizeof(IMAGE_BASE_RELOCATION)) {
        size_t relOff = 0;
        if (rvaToFileOffset(relDir.VirtualAddress, relOff)) {
            size_t pos = 0;
            while (pos + sizeof(IMAGE_BASE_RELOCATION) <= relDir.Size &&
                   relOff + pos + sizeof(IMAGE_BASE_RELOCATION) <= disk.size()) {
                const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(disk.data() + relOff + pos);
                if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
                    pos + blk->SizeOfBlock > relDir.Size ||
                    relOff + pos + blk->SizeOfBlock > disk.size()) {
                    break;
                }
                size_t count = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
                const auto* entries = reinterpret_cast<const uint16_t*>(blk + 1);
                for (size_t k = 0; k < count; ++k) {
                    uint16_t type = entries[k] >> 12;
                    uint16_t off = entries[k] & 0x0FFF;
                    if (type == IMAGE_REL_BASED_DIR64 || type == IMAGE_REL_BASED_HIGHLOW) {
                        relocs.push_back({blk->VirtualAddress + off, type});
                    }
                }
                pos += blk->SizeOfBlock;
            }
        }
    }

    total.verified = true;
    total.matched = true;

    for (WORD i = 0; i < numSecs; ++i) {
        if (!(secs[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) ||
            (secs[i].Characteristics & IMAGE_SCN_MEM_WRITE)) {
            continue;
        }
        uint32_t secVa = secs[i].VirtualAddress;
        size_t compareLen = std::min<size_t>(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
        if (compareLen == 0 ||
            static_cast<size_t>(secs[i].PointerToRawData) + compareLen > disk.size()) {
            continue;
        }

        char secNameBuf[9]{};
        std::memcpy(secNameBuf, secs[i].Name, 8);
        std::string secName(secNameBuf);

        std::vector<uint8_t> expected(
            disk.begin() + secs[i].PointerToRawData,
            disk.begin() + secs[i].PointerToRawData + compareLen);

        // Apply Windows PE loader relocations to our local copy of the disk section
        for (const auto& ri : relocs) {
            if (ri.rva < secVa) continue;
            uint32_t rel = ri.rva - secVa;
            if (ri.type == IMAGE_REL_BASED_DIR64 && rel + 8 <= expected.size()) {
                uint64_t v = 0;
                std::memcpy(&v, expected.data() + rel, 8);
                v = static_cast<uint64_t>(static_cast<int64_t>(v) + relocDelta);
                std::memcpy(expected.data() + rel, &v, 8);
            } else if (ri.type == IMAGE_REL_BASED_HIGHLOW && rel + 4 <= expected.size()) {
                uint32_t v = 0;
                std::memcpy(&v, expected.data() + rel, 4);
                v = static_cast<uint32_t>(static_cast<int64_t>(v) + relocDelta);
                std::memcpy(expected.data() + rel, &v, 4);
            }
        }

        // Compare byte-for-byte against live memory
        auto secRes = compareSectionBytes(secName, secVa, expected.data(), memBase + secVa, compareLen);
        total.sectionsChecked++;
        total.bytesCompared += secRes.bytesCompared;
        if (!secRes.matched) {
            if (total.mismatchCount == 0) {
                total.firstMismatchSection = secRes.firstMismatchSection;
                total.firstMismatchRva = secRes.firstMismatchRva;
                total.expectedByte = secRes.expectedByte;
                total.actualByte = secRes.actualByte;
                total.detail = secRes.detail;
            }
            total.mismatchCount += secRes.mismatchCount;
            total.matched = false;
        }

        // Also inspect working set pages for Copy-on-Write telemetry
        size_t pageCount = (compareLen + 4095) / 4096;
        if (pageCount > 0 && pageCount <= 2048) {
            std::vector<PSAPI_WORKING_SET_EX_INFORMATION> ws(pageCount);
            for (size_t p = 0; p < pageCount; ++p) {
                ws[p].VirtualAddress = const_cast<uint8_t*>(memBase + secVa + p * 4096);
            }
            if (QueryWorkingSetEx(GetCurrentProcess(), ws.data(),
                                  static_cast<DWORD>(ws.size() * sizeof(PSAPI_WORKING_SET_EX_INFORMATION)))) {
                for (const auto& w : ws) {
                    if (w.VirtualAttributes.Valid && !w.VirtualAttributes.Shared) {
                        total.privateTextPages++;
                    }
                }
            }
        }
    }

    if (total.matched) {
        std::ostringstream oss;
        oss << "Verified " << total.sectionsChecked << " executable section(s) ("
            << total.bytesCompared << " bytes) byte-for-byte against on-disk PE (0 patches, 0 INT3)";
        total.detail = oss.str();
    }
    return total;
}

} // namespace dp
