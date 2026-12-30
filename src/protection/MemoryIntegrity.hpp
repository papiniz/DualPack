#pragma once

#include "protection/ProtectionTypes.hpp"
#include <cstdint>
#include <filesystem>
#include <set>
#include <string>
#include <vector>

namespace dp {

struct DiskVsMemoryResult {
    bool verified = false;
    bool matched = true;
    size_t sectionsChecked = 0;
    size_t bytesCompared = 0;
    size_t mismatchCount = 0;
    std::string firstMismatchSection;
    uint32_t firstMismatchRva = 0;
    uint8_t expectedByte = 0;
    uint8_t actualByte = 0;
    size_t privateTextPages = 0;
    std::string detail;
};

struct SectionBaseline {
    std::string name;
    uint32_t virtualAddress = 0;
    uint32_t virtualSize = 0;
    uint32_t characteristics = 0;
    uint32_t initialProtect = 0;
    uint32_t crc32 = 0;
    uint64_t crc64 = 0;
};

struct MemoryIntegrityBaseline {
    bool valid = false;
    std::string capturedAt;
    uintptr_t imageBase = 0;
    uint32_t sizeOfImage = 0;
    std::vector<SectionBaseline> executableSections;
    std::set<std::string> baselineModules; // lowercase full paths
};

class MemoryIntegrity {
public:
    // Read-only capture of current process's executable sections and loaded modules.
    // Accounts for normal Windows ASLR, relocations, and IAT writes by measuring only
    // post-relocation read-only executable section protections and backing-file presence.
    static MemoryIntegrityBaseline captureBaseline();

    // Compares live process memory & module list against the captured baseline.
    static ModuleAssessmentResult verifyAgainstBaseline(
        const AntiDumperConfig& cfg,
        const MemoryIntegrityBaseline& baseline);

    // Relocation-aware byte-for-byte comparison of live in-memory executable sections (.text)
    // against the authentic on-disk PE file. Catches ANY single-byte NOP (0x90), JMP patch,
    // inline hook, or INT3 (0xCC) software breakpoint — even if applied before main() ran.
    static DiskVsMemoryResult verifyDiskVsMemoryExecutableSections(
        const std::filesystem::path& exePath = {});

    // Pure helper for deterministic unit testing of section byte comparison.
    static DiskVsMemoryResult compareSectionBytes(
        const std::string& sectionName,
        uint32_t sectionRva,
        const uint8_t* expectedBytes,
        const uint8_t* actualBytes,
        size_t size);
};

} // namespace dp
