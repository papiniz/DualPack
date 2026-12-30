#pragma once

#include "core/Result.hpp"
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace dp {

// Max payload size allowed per payload (1 GiB by default, configurable up to 2 GiB).
inline constexpr uint64_t kDefaultMaxPayloadBytes = 1024ULL * 1024ULL * 1024ULL;

std::wstring utf8ToWide(const std::string& utf8);
std::string wideToUtf8(const std::wstring& wide);

// Sanitizes a virtual filename for extraction (blocks .., drive letters, reserved device names, and slashes).
Expected<std::wstring> sanitizeFilename(const std::wstring& name);

// Validates that candidatePath stays inside rootDir after normalization.
Expected<std::filesystem::path> resolveSafeChildPath(
    const std::filesystem::path& rootDir,
    const std::wstring& relativeName);

// Generates a collision-free virtual filename when two payloads share the same basename.
std::wstring deduplicateFilename(const std::wstring& preferred, const std::vector<std::wstring>& existing);

// Reads/writes entire small files safely via Win32 Unicode APIs.
Expected<std::vector<uint8_t>> readFileBytes(const std::filesystem::path& path, uint64_t maxBytes = kDefaultMaxPayloadBytes);
Result writeFileBytes(const std::filesystem::path& path, const uint8_t* data, size_t size);

std::filesystem::path getExeDirectory();
std::filesystem::path getAppDataDirectory();

} // namespace dp
