#include "pe/PeSectionBuilder.hpp"
#include "pe/PeAnalyzer.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <algorithm>
#include <cstring>

namespace dp {

namespace {

uint32_t alignUp(uint32_t value, uint32_t align) {
    if (align == 0) return value;
    uint32_t rem = value % align;
    return rem == 0 ? value : value + (align - rem);
}

} // namespace

Result PeSectionBuilder::writeCustomSection(
    const std::filesystem::path& pePath,
    const std::string& sectionName,
    const std::vector<uint8_t>& sectionData) {
    if (sectionName.empty() || sectionName.size() > 8) {
        return Result::Fail("PE section name must be 1..8 characters");
    }

    auto bytesExp = readFileBytes(pePath, 2ULL * 1024ULL * 1024ULL * 1024ULL);
    if (!bytesExp) return Result::Fail(bytesExp.error);
    std::vector<uint8_t> img = std::move(bytesExp.value);

    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return Result::Fail("Invalid PE file");
    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, img.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return Result::Fail("Invalid DOS header");

    size_t ntOff = static_cast<size_t>(dos.e_lfanew);
    if (ntOff + 4 + sizeof(IMAGE_FILE_HEADER) > img.size()) return Result::Fail("Invalid NT header offset");

    uint32_t peSig = 0;
    std::memcpy(&peSig, img.data() + ntOff, sizeof(peSig));
    if (peSig != IMAGE_NT_SIGNATURE) return Result::Fail("Invalid PE signature");

    IMAGE_FILE_HEADER fh{};
    std::memcpy(&fh, img.data() + ntOff + 4, sizeof(fh));
    size_t optOff = ntOff + 4 + sizeof(IMAGE_FILE_HEADER);
    uint16_t magic = 0;
    std::memcpy(&magic, img.data() + optOff, sizeof(magic));

    uint32_t secAlign = 0, fileAlign = 0, sizeOfHeaders = 0;
    size_t checkSumOff = 0, sizeOfImageOff = 0, sizeOfInitDataOff = 0;
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64 opt{};
        std::memcpy(&opt, img.data() + optOff, sizeof(opt));
        secAlign = opt.SectionAlignment;
        fileAlign = opt.FileAlignment;
        sizeOfHeaders = opt.SizeOfHeaders;
        checkSumOff = optOff + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
        sizeOfImageOff = optOff + offsetof(IMAGE_OPTIONAL_HEADER64, SizeOfImage);
        sizeOfInitDataOff = optOff + offsetof(IMAGE_OPTIONAL_HEADER64, SizeOfInitializedData);
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        IMAGE_OPTIONAL_HEADER32 opt{};
        std::memcpy(&opt, img.data() + optOff, sizeof(opt));
        secAlign = opt.SectionAlignment;
        fileAlign = opt.FileAlignment;
        sizeOfHeaders = opt.SizeOfHeaders;
        checkSumOff = optOff + offsetof(IMAGE_OPTIONAL_HEADER32, CheckSum);
        sizeOfImageOff = optOff + offsetof(IMAGE_OPTIONAL_HEADER32, SizeOfImage);
        sizeOfInitDataOff = optOff + offsetof(IMAGE_OPTIONAL_HEADER32, SizeOfInitializedData);
    } else {
        return Result::Fail("Unsupported PE optional header");
    }

    size_t secTableOff = optOff + fh.SizeOfOptionalHeader;
    size_t existingCount = fh.NumberOfSections;

    // If last section already has the target name, replace it cleanly; otherwise append.
    bool replacingLast = false;
    IMAGE_SECTION_HEADER lastSh{};
    if (existingCount > 0) {
        std::memcpy(&lastSh, img.data() + secTableOff + (existingCount - 1) * sizeof(IMAGE_SECTION_HEADER), sizeof(lastSh));
        char nameBuf[9]{};
        std::memcpy(nameBuf, lastSh.Name, 8);
        if (sectionName == nameBuf) {
            replacingLast = true;
        }
    }

    size_t targetIdx = replacingLast ? (existingCount - 1) : existingCount;
    if (!replacingLast) {
        size_t neededHeaderEnd = secTableOff + (existingCount + 1) * sizeof(IMAGE_SECTION_HEADER);
        if (neededHeaderEnd > sizeOfHeaders || neededHeaderEnd > img.size()) {
            return Result::Fail("Insufficient PE header slack to add section header");
        }
        // Verify slack bytes are zero
        for (size_t i = secTableOff + existingCount * sizeof(IMAGE_SECTION_HEADER); i < neededHeaderEnd; ++i) {
            if (img[i] != 0) {
                return Result::Fail("PE header slack is occupied; cannot safely insert section header");
            }
        }
    }

    uint32_t newVa = secAlign;
    uint32_t newRawOff = sizeOfHeaders;
    if (targetIdx > 0) {
        IMAGE_SECTION_HEADER prev{};
        std::memcpy(&prev, img.data() + secTableOff + (targetIdx - 1) * sizeof(IMAGE_SECTION_HEADER), sizeof(prev));
        uint32_t prevSpan = std::max(prev.Misc.VirtualSize, prev.SizeOfRawData);
        newVa = alignUp(prev.VirtualAddress + prevSpan, secAlign);
        newRawOff = alignUp(prev.PointerToRawData + prev.SizeOfRawData, fileAlign);
    }

    if (replacingLast && lastSh.PointerToRawData > 0 && lastSh.PointerToRawData <= img.size()) {
        img.resize(lastSh.PointerToRawData);
    }
    // Truncate any trailing overlay past the last section raw end so the PE layout stays exact.
    if (img.size() < newRawOff) {
        img.resize(newRawOff, 0);
    } else if (!replacingLast && targetIdx > 0) {
        img.resize(newRawOff, 0);
    }

    uint32_t vSize = static_cast<uint32_t>(sectionData.size());
    uint32_t rSize = alignUp(vSize, fileAlign);
    img.resize(static_cast<size_t>(newRawOff) + rSize, 0);
    if (!sectionData.empty()) {
        std::memcpy(img.data() + newRawOff, sectionData.data(), sectionData.size());
    }

    IMAGE_SECTION_HEADER newSh{};
    std::memcpy(newSh.Name, sectionName.data(), std::min<size_t>(sectionName.size(), 8));
    newSh.Misc.VirtualSize = vSize;
    newSh.VirtualAddress = newVa;
    newSh.SizeOfRawData = rSize;
    newSh.PointerToRawData = newRawOff;
    newSh.Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    std::memcpy(img.data() + secTableOff + targetIdx * sizeof(IMAGE_SECTION_HEADER), &newSh, sizeof(newSh));

    if (!replacingLast) {
        fh.NumberOfSections = static_cast<uint16_t>(existingCount + 1);
        std::memcpy(img.data() + ntOff + 4, &fh, sizeof(fh));
    }

    // Recompute SizeOfInitializedData across all initialized-data sections for PE header consistency
    uint32_t totalInitData = 0;
    for (uint16_t i = 0; i < fh.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sh{};
        std::memcpy(&sh, img.data() + secTableOff + i * sizeof(IMAGE_SECTION_HEADER), sizeof(sh));
        if (sh.Characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) {
            totalInitData += sh.SizeOfRawData;
        }
    }
    std::memcpy(img.data() + sizeOfInitDataOff, &totalInitData, sizeof(totalInitData));

    uint32_t newSizeOfImage = alignUp(newVa + std::max<uint32_t>(vSize, 1), secAlign);
    std::memcpy(img.data() + sizeOfImageOff, &newSizeOfImage, sizeof(newSizeOfImage));

    uint32_t cs = PeAnalyzer::computePeCheckSum(img.data(), img.size(), checkSumOff);
    std::memcpy(img.data() + checkSumOff, &cs, sizeof(cs));

    return writeFileBytes(pePath, img.data(), img.size());
}

Expected<std::vector<uint8_t>> PeSectionBuilder::readCustomSection(
    const std::filesystem::path& pePath,
    const std::string& sectionName) {
    HANDLE h = CreateFileW(pePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return Expected<std::vector<uint8_t>>::Fail("Cannot open PE file");
    }

    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(h, &fileSize) || fileSize.QuadPart < static_cast<LONGLONG>(sizeof(IMAGE_DOS_HEADER))) {
        CloseHandle(h);
        return Expected<std::vector<uint8_t>>::Fail("PE file too small");
    }

    // Read headers first (up to 64 KiB) to locate section without reading entire multi-hundred-MB file twice.
    DWORD hdrBytesToRead = static_cast<DWORD>(std::min<LONGLONG>(fileSize.QuadPart, 65536));
    std::vector<uint8_t> hdr(hdrBytesToRead);
    DWORD readBytes = 0;
    if (!ReadFile(h, hdr.data(), hdrBytesToRead, &readBytes, nullptr) || readBytes < sizeof(IMAGE_DOS_HEADER)) {
        CloseHandle(h);
        return Expected<std::vector<uint8_t>>::Fail("Failed to read PE headers");
    }

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, hdr.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0) {
        CloseHandle(h);
        return Expected<std::vector<uint8_t>>::Fail("Invalid DOS header");
    }

    size_t ntOff = static_cast<size_t>(dos.e_lfanew);
    if (ntOff + 4 + sizeof(IMAGE_FILE_HEADER) > readBytes) {
        CloseHandle(h);
        return Expected<std::vector<uint8_t>>::Fail("NT header outside initial header block");
    }
    uint32_t peSig = 0;
    std::memcpy(&peSig, hdr.data() + ntOff, sizeof(peSig));
    if (peSig != IMAGE_NT_SIGNATURE) {
        CloseHandle(h);
        return Expected<std::vector<uint8_t>>::Fail("Invalid PE signature");
    }
    IMAGE_FILE_HEADER fh{};
    std::memcpy(&fh, hdr.data() + ntOff + 4, sizeof(fh));
    size_t secTableOff = ntOff + 4 + sizeof(IMAGE_FILE_HEADER) + fh.SizeOfOptionalHeader;
    if (secTableOff + static_cast<size_t>(fh.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER) > readBytes) {
        CloseHandle(h);
        return Expected<std::vector<uint8_t>>::Fail("Section table out of header bounds");
    }

    for (uint16_t i = 0; i < fh.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sh{};
        std::memcpy(&sh, hdr.data() + secTableOff + i * sizeof(IMAGE_SECTION_HEADER), sizeof(sh));
        char nameBuf[9]{};
        std::memcpy(nameBuf, sh.Name, 8);
        if (sectionName == nameBuf) {
            uint32_t actualSize = sh.Misc.VirtualSize > 0
                ? std::min(sh.Misc.VirtualSize, sh.SizeOfRawData)
                : sh.SizeOfRawData;
            if (static_cast<LONGLONG>(sh.PointerToRawData) + actualSize > fileSize.QuadPart) {
                CloseHandle(h);
                return Expected<std::vector<uint8_t>>::Fail("Section bounds exceed file size");
            }
            LARGE_INTEGER pos{};
            pos.QuadPart = sh.PointerToRawData;
            if (!SetFilePointerEx(h, pos, nullptr, FILE_BEGIN)) {
                CloseHandle(h);
                return Expected<std::vector<uint8_t>>::Fail("Failed to seek to section");
            }
            std::vector<uint8_t> out(actualSize);
            size_t totalRead = 0;
            while (totalRead < actualSize) {
                DWORD chunk = static_cast<DWORD>(std::min<size_t>(actualSize - totalRead, 4 * 1024 * 1024));
                DWORD got = 0;
                if (!ReadFile(h, out.data() + totalRead, chunk, &got, nullptr) || got == 0) {
                    CloseHandle(h);
                    return Expected<std::vector<uint8_t>>::Fail("Failed reading section data");
                }
                totalRead += got;
            }
            CloseHandle(h);
            return Expected<std::vector<uint8_t>>::Ok(std::move(out));
        }
    }

    CloseHandle(h);
    return Expected<std::vector<uint8_t>>::Fail("PE section not found: " + sectionName);
}

} // namespace dp
