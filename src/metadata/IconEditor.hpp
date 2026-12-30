#pragma once

#include "core/Result.hpp"
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace dp {

struct IconFrameInfo {
    uint16_t width = 0;   // 256 if raw byte was 0
    uint16_t height = 0;  // 256 if raw byte was 0
    uint16_t bitCount = 32;
    uint32_t dataSize = 0;
    bool isPng = false;
};

struct IconInspectResult {
    std::vector<IconFrameInfo> frames;
    std::string previewDataUrl; // Base64 PNG or ICO data URL for WebView2 <img> preview
    std::vector<uint8_t> rawIcoBytes;
};

class IconEditor {
public:
    // Reads and validates a .ico file and returns multi-resolution frame info + preview data URL.
    static Expected<IconInspectResult> inspectIcoFile(const std::filesystem::path& icoPath);

    // Extracts the primary icon group from an existing EXE/DLL into raw .ico bytes + preview.
    static Expected<IconInspectResult> extractIconFromExecutable(const std::filesystem::path& pePath);

    // Writes an .ico file (all resolutions) into target EXE's RT_GROUP_ICON + RT_ICON resources.
    static Result applyIcoBytesToExe(const std::filesystem::path& exePath, const std::vector<uint8_t>& icoBytes);
    static Result applyIcoFileToExe(const std::filesystem::path& exePath, const std::filesystem::path& icoPath);

    // Generates a clean multi-resolution (16x16, 32x32, 48x48) default DualPack icon in memory.
    static std::vector<uint8_t> buildDefaultIcoBytes();

    static std::string base64Encode(const uint8_t* data, size_t size);
};

} // namespace dp
