#pragma once

#include "core/Result.hpp"
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace dp {

class PeSectionBuilder {
public:
    // Appends or replaces a named PE section (max 8 chars, e.g. ".dpvm") in a PE32/PE32+ image on disk.
    // Updates NumberOfSections, SizeOfImage, and PE CheckSum.
    static Result writeCustomSection(
        const std::filesystem::path& pePath,
        const std::string& sectionName,
        const std::vector<uint8_t>& sectionData);

    // Reads the raw contents of a named PE section from disk (up to VirtualSize, falling back to RawSize).
    static Expected<std::vector<uint8_t>> readCustomSection(
        const std::filesystem::path& pePath,
        const std::string& sectionName);
};

} // namespace dp
