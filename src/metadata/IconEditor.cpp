#include "metadata/IconEditor.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <algorithm>
#include <cstring>

namespace dp {

namespace {

#pragma pack(push, 2)
struct IcoDirHeader {
    uint16_t idReserved;
    uint16_t idType;
    uint16_t idCount;
};

struct IcoDirEntryFile {
    uint8_t bWidth;
    uint8_t bHeight;
    uint8_t bColorCount;
    uint8_t bReserved;
    uint16_t wPlanes;
    uint16_t wBitCount;
    uint32_t dwBytesInRes;
    uint32_t dwImageOffset;
};

struct GrpIconDirEntry {
    uint8_t bWidth;
    uint8_t bHeight;
    uint8_t bColorCount;
    uint8_t bReserved;
    uint16_t wPlanes;
    uint16_t wBitCount;
    uint32_t dwBytesInRes;
    uint16_t nID;
};
#pragma pack(pop)

struct ParsedIcoFrame {
    IcoDirEntryFile entry{};
    std::vector<uint8_t> data;
    IconFrameInfo info{};
};

Expected<std::vector<ParsedIcoFrame>> parseIcoBytes(const std::vector<uint8_t>& bytes) {
    if (bytes.size() < sizeof(IcoDirHeader)) {
        return Expected<std::vector<ParsedIcoFrame>>::Fail("ICO file too small");
    }
    IcoDirHeader hdr{};
    std::memcpy(&hdr, bytes.data(), sizeof(hdr));
    if (hdr.idReserved != 0 || hdr.idType != 1 || hdr.idCount == 0 || hdr.idCount > 64) {
        return Expected<std::vector<ParsedIcoFrame>>::Fail("Invalid ICO header");
    }
    size_t tableBytes = sizeof(IcoDirHeader) + static_cast<size_t>(hdr.idCount) * sizeof(IcoDirEntryFile);
    if (bytes.size() < tableBytes) {
        return Expected<std::vector<ParsedIcoFrame>>::Fail("ICO directory table truncated");
    }

    std::vector<ParsedIcoFrame> frames;
    for (uint16_t i = 0; i < hdr.idCount; ++i) {
        IcoDirEntryFile e{};
        std::memcpy(&e, bytes.data() + sizeof(IcoDirHeader) + i * sizeof(IcoDirEntryFile), sizeof(e));
        if (static_cast<uint64_t>(e.dwImageOffset) + e.dwBytesInRes > bytes.size() || e.dwBytesInRes < 8) {
            return Expected<std::vector<ParsedIcoFrame>>::Fail("ICO frame bounds invalid");
        }
        ParsedIcoFrame pf;
        pf.entry = e;
        pf.data.assign(bytes.begin() + e.dwImageOffset, bytes.begin() + e.dwImageOffset + e.dwBytesInRes);
        pf.info.width = (e.bWidth == 0) ? 256 : e.bWidth;
        pf.info.height = (e.bHeight == 0) ? 256 : e.bHeight;
        pf.info.bitCount = e.wBitCount ? e.wBitCount : 32;
        pf.info.dataSize = e.dwBytesInRes;
        static constexpr uint8_t kPngSig[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
        pf.info.isPng = (pf.data.size() >= 8 && std::memcmp(pf.data.data(), kPngSig, 8) == 0);
        frames.push_back(std::move(pf));
    }
    return Expected<std::vector<ParsedIcoFrame>>::Ok(std::move(frames));
}

struct EnumGroupCtx {
    LPCWSTR firstGroupName = nullptr;
    bool allocated = false;
};

BOOL CALLBACK enumGroupIconProc(HMODULE, LPCWSTR, LPWSTR lpName, LONG_PTR lParam) {
    auto* ctx = reinterpret_cast<EnumGroupCtx*>(lParam);
    if (IS_INTRESOURCE(lpName)) {
        ctx->firstGroupName = lpName;
        ctx->allocated = false;
    } else {
        ctx->firstGroupName = _wcsdup(lpName);
        ctx->allocated = true;
    }
    return FALSE; // stop after first group
}

struct ExistingResEntry {
    bool isInt = true;
    WORD intId = 0;
    std::wstring strName;
    WORD lang = 0x0409;
};

struct EnumResCtx {
    std::vector<ExistingResEntry> items;
};

BOOL CALLBACK enumResLangCaptureProc(HMODULE, LPCWSTR, LPCWSTR lpName, WORD wLang, LONG_PTR lParam) {
    auto* ctx = reinterpret_cast<EnumResCtx*>(lParam);
    ExistingResEntry e;
    if (IS_INTRESOURCE(lpName)) {
        e.isInt = true;
        e.intId = static_cast<WORD>(reinterpret_cast<ULONG_PTR>(lpName));
    } else {
        e.isInt = false;
        e.strName = lpName;
    }
    e.lang = wLang;
    ctx->items.push_back(std::move(e));
    return TRUE;
}

BOOL CALLBACK enumResNameForLangProc(HMODULE hMod, LPCWSTR lpType, LPWSTR lpName, LONG_PTR lParam) {
    EnumResourceLanguagesW(hMod, lpType, lpName, enumResLangCaptureProc, lParam);
    return TRUE;
}

std::vector<uint8_t> buildSingleBmpFrame(uint32_t size) {
    // 32-bit BGRA DIB (XOR mask bottom-up + 1-bpp AND mask)
    uint32_t xorSize = size * size * 4;
    uint32_t andStride = ((size + 31) / 32) * 4;
    uint32_t andSize = andStride * size;

    BITMAPINFOHEADER bih{};
    bih.biSize = sizeof(BITMAPINFOHEADER);
    bih.biWidth = static_cast<LONG>(size);
    bih.biHeight = static_cast<LONG>(size * 2); // XOR + AND
    bih.biPlanes = 1;
    bih.biBitCount = 32;
    bih.biCompression = BI_RGB;
    bih.biSizeImage = xorSize + andSize;

    std::vector<uint8_t> out(sizeof(BITMAPINFOHEADER) + xorSize + andSize, 0);
    std::memcpy(out.data(), &bih, sizeof(bih));

    uint8_t* pixels = out.data() + sizeof(BITMAPINFOHEADER);
    // Crisp dark graphite square with subtle steel-blue dual-bracket mark
    for (uint32_t y = 0; y < size; ++y) {
        for (uint32_t x = 0; x < size; ++x) {
            size_t idx = (y * size + x) * 4;
            bool border = (x == 0 || y == 0 || x == size - 1 || y == size - 1);
            uint32_t m = size / 4;
            bool leftBlock = (x >= m && x < size / 2 - 1 && y >= m && y < size - m);
            bool rightBlock = (x >= size / 2 + 1 && x < size - m && y >= m && y < size - m);
            if (border) {
                pixels[idx + 0] = 0x50; pixels[idx + 1] = 0x50; pixels[idx + 2] = 0x55; pixels[idx + 3] = 0xFF;
            } else if (leftBlock) {
                pixels[idx + 0] = 0xF7; pixels[idx + 1] = 0x8F; pixels[idx + 2] = 0x4F; pixels[idx + 3] = 0xFF; // #4f8ff7 in BGRA
            } else if (rightBlock) {
                pixels[idx + 0] = 0xED; pixels[idx + 1] = 0xED; pixels[idx + 2] = 0xED; pixels[idx + 3] = 0xFF;
            } else {
                pixels[idx + 0] = 0x1B; pixels[idx + 1] = 0x19; pixels[idx + 2] = 0x19; pixels[idx + 3] = 0xFF;
            }
        }
    }
    return out;
}

} // namespace

std::string IconEditor::base64Encode(const uint8_t* data, size_t size) {
    static constexpr char kTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((size + 2) / 3) * 4);
    for (size_t i = 0; i < size; i += 3) {
        uint32_t b = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < size) b |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < size) b |= static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTbl[(b >> 18) & 0x3F]);
        out.push_back(kTbl[(b >> 12) & 0x3F]);
        out.push_back((i + 1 < size) ? kTbl[(b >> 6) & 0x3F] : '=');
        out.push_back((i + 2 < size) ? kTbl[b & 0x3F] : '=');
    }
    return out;
}

Expected<IconInspectResult> IconEditor::inspectIcoFile(const std::filesystem::path& icoPath) {
    auto bytesExp = readFileBytes(icoPath, 16 * 1024 * 1024);
    if (!bytesExp) return Expected<IconInspectResult>::Fail(bytesExp.error);

    auto framesExp = parseIcoBytes(bytesExp.value);
    if (!framesExp) return Expected<IconInspectResult>::Fail(framesExp.error);

    IconInspectResult res;
    res.rawIcoBytes = std::move(bytesExp.value);
    for (const auto& f : framesExp.value) {
        res.frames.push_back(f.info);
    }
    res.previewDataUrl = "data:image/x-icon;base64," + base64Encode(res.rawIcoBytes.data(), res.rawIcoBytes.size());
    return Expected<IconInspectResult>::Ok(std::move(res));
}

Expected<IconInspectResult> IconEditor::extractIconFromExecutable(const std::filesystem::path& pePath) {
    HMODULE hMod = LoadLibraryExW(pePath.c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if (!hMod) {
        return Expected<IconInspectResult>::Fail("Cannot load PE module for icon extraction");
    }

    EnumGroupCtx ctx{};
    EnumResourceNamesW(hMod, RT_GROUP_ICON, enumGroupIconProc, reinterpret_cast<LONG_PTR>(&ctx));
    if (!ctx.firstGroupName) {
        FreeLibrary(hMod);
        return Expected<IconInspectResult>::Fail("No RT_GROUP_ICON resource found in executable");
    }

    HRSRC hGrp = FindResourceW(hMod, ctx.firstGroupName, RT_GROUP_ICON);
    if (ctx.allocated) free(const_cast<LPWSTR>(ctx.firstGroupName));
    if (!hGrp) {
        FreeLibrary(hMod);
        return Expected<IconInspectResult>::Fail("FindResourceW(RT_GROUP_ICON) failed");
    }

    HGLOBAL hGrpData = LoadResource(hMod, hGrp);
    DWORD grpSize = SizeofResource(hMod, hGrp);
    const uint8_t* grpPtr = hGrpData ? static_cast<const uint8_t*>(LockResource(hGrpData)) : nullptr;
    if (!grpPtr || grpSize < sizeof(IcoDirHeader)) {
        FreeLibrary(hMod);
        return Expected<IconInspectResult>::Fail("Invalid RT_GROUP_ICON resource");
    }

    IcoDirHeader hdr{};
    std::memcpy(&hdr, grpPtr, sizeof(hdr));
    if (hdr.idCount == 0 || grpSize < sizeof(IcoDirHeader) + hdr.idCount * sizeof(GrpIconDirEntry)) {
        FreeLibrary(hMod);
        return Expected<IconInspectResult>::Fail("Truncated RT_GROUP_ICON entries");
    }

    std::vector<IcoDirEntryFile> fileEntries;
    std::vector<std::vector<uint8_t>> frameData;
    uint32_t offset = static_cast<uint32_t>(sizeof(IcoDirHeader) + hdr.idCount * sizeof(IcoDirEntryFile));

    IconInspectResult res;
    for (uint16_t i = 0; i < hdr.idCount; ++i) {
        GrpIconDirEntry ge{};
        std::memcpy(&ge, grpPtr + sizeof(IcoDirHeader) + i * sizeof(GrpIconDirEntry), sizeof(ge));
        HRSRC hIcon = FindResourceW(hMod, MAKEINTRESOURCEW(ge.nID), RT_ICON);
        if (!hIcon) continue;
        HGLOBAL hIconData = LoadResource(hMod, hIcon);
        DWORD iconSize = SizeofResource(hMod, hIcon);
        const uint8_t* iconPtr = hIconData ? static_cast<const uint8_t*>(LockResource(hIconData)) : nullptr;
        if (!iconPtr || iconSize == 0) continue;

        IcoDirEntryFile fe{};
        fe.bWidth = ge.bWidth;
        fe.bHeight = ge.bHeight;
        fe.bColorCount = ge.bColorCount;
        fe.bReserved = ge.bReserved;
        fe.wPlanes = ge.wPlanes;
        fe.wBitCount = ge.wBitCount;
        fe.dwBytesInRes = iconSize;
        fe.dwImageOffset = offset;
        offset += iconSize;

        fileEntries.push_back(fe);
        frameData.emplace_back(iconPtr, iconPtr + iconSize);

        IconFrameInfo fi;
        fi.width = (ge.bWidth == 0) ? 256 : ge.bWidth;
        fi.height = (ge.bHeight == 0) ? 256 : ge.bHeight;
        fi.bitCount = ge.wBitCount ? ge.wBitCount : 32;
        fi.dataSize = iconSize;
        res.frames.push_back(fi);
    }
    FreeLibrary(hMod);

    if (fileEntries.empty()) {
        return Expected<IconInspectResult>::Fail("Executable contains no readable icon frames");
    }

    IcoDirHeader outHdr{0, 1, static_cast<uint16_t>(fileEntries.size())};
    res.rawIcoBytes.resize(sizeof(IcoDirHeader) + fileEntries.size() * sizeof(IcoDirEntryFile));
    std::memcpy(res.rawIcoBytes.data(), &outHdr, sizeof(outHdr));
    for (size_t i = 0; i < fileEntries.size(); ++i) {
        std::memcpy(res.rawIcoBytes.data() + sizeof(IcoDirHeader) + i * sizeof(IcoDirEntryFile),
                    &fileEntries[i], sizeof(IcoDirEntryFile));
    }
    for (const auto& fd : frameData) {
        res.rawIcoBytes.insert(res.rawIcoBytes.end(), fd.begin(), fd.end());
    }
    res.previewDataUrl = "data:image/x-icon;base64," + base64Encode(res.rawIcoBytes.data(), res.rawIcoBytes.size());
    return Expected<IconInspectResult>::Ok(std::move(res));
}

Result IconEditor::applyIcoBytesToExe(const std::filesystem::path& exePath, const std::vector<uint8_t>& icoBytes) {
    auto framesExp = parseIcoBytes(icoBytes);
    if (!framesExp) return Result::Fail(framesExp.error);
    const auto& frames = framesExp.value;

    EnumResCtx existingIcons{};
    EnumResCtx existingGroups{};
    HMODULE hMod = LoadLibraryExW(exePath.c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if (hMod) {
        EnumResourceNamesW(hMod, RT_ICON, enumResNameForLangProc, reinterpret_cast<LONG_PTR>(&existingIcons));
        EnumResourceNamesW(hMod, RT_GROUP_ICON, enumResNameForLangProc, reinterpret_cast<LONG_PTR>(&existingGroups));
        FreeLibrary(hMod);
    }

    HANDLE hRes = BeginUpdateResourceW(exePath.c_str(), FALSE);
    if (!hRes) {
        return Result::Fail("BeginUpdateResourceW failed for icon update", static_cast<int>(GetLastError()));
    }

    for (const auto& item : existingIcons.items) {
        bool willOverwrite = item.isInt && item.intId >= 1 && item.intId <= frames.size() && item.lang == 0x0409;
        if (!willOverwrite) {
            LPCWSTR nm = item.isInt ? MAKEINTRESOURCEW(item.intId) : item.strName.c_str();
            UpdateResourceW(hRes, RT_ICON, nm, item.lang, nullptr, 0);
        }
    }
    for (const auto& grp : existingGroups.items) {
        bool willOverwrite = grp.isInt && grp.intId == 1 && grp.lang == 0x0409;
        if (!willOverwrite) {
            LPCWSTR nm = grp.isInt ? MAKEINTRESOURCEW(grp.intId) : grp.strName.c_str();
            UpdateResourceW(hRes, RT_GROUP_ICON, nm, grp.lang, nullptr, 0);
        }
    }

    std::vector<uint8_t> grpBlob(sizeof(IcoDirHeader) + frames.size() * sizeof(GrpIconDirEntry));
    IcoDirHeader grpHdr{0, 1, static_cast<uint16_t>(frames.size())};
    std::memcpy(grpBlob.data(), &grpHdr, sizeof(grpHdr));

    for (size_t i = 0; i < frames.size(); ++i) {
        WORD iconId = static_cast<WORD>(i + 1);
        const auto& f = frames[i];
        if (!UpdateResourceW(hRes, RT_ICON, MAKEINTRESOURCEW(iconId), 0x0409,
                             const_cast<uint8_t*>(f.data.data()), static_cast<DWORD>(f.data.size()))) {
            DWORD err = GetLastError();
            EndUpdateResourceW(hRes, TRUE);
            return Result::Fail("UpdateResourceW(RT_ICON) failed", static_cast<int>(err));
        }

        GrpIconDirEntry ge{};
        ge.bWidth = f.entry.bWidth;
        ge.bHeight = f.entry.bHeight;
        ge.bColorCount = f.entry.bColorCount;
        ge.bReserved = f.entry.bReserved;
        ge.wPlanes = f.entry.wPlanes ? f.entry.wPlanes : 1;
        ge.wBitCount = f.entry.wBitCount ? f.entry.wBitCount : 32;
        ge.dwBytesInRes = static_cast<uint32_t>(f.data.size());
        ge.nID = iconId;
        std::memcpy(grpBlob.data() + sizeof(IcoDirHeader) + i * sizeof(GrpIconDirEntry), &ge, sizeof(ge));
    }

    if (!UpdateResourceW(hRes, RT_GROUP_ICON, MAKEINTRESOURCEW(1), 0x0409,
                         grpBlob.data(), static_cast<DWORD>(grpBlob.size()))) {
        DWORD err = GetLastError();
        EndUpdateResourceW(hRes, TRUE);
        return Result::Fail("UpdateResourceW(RT_GROUP_ICON) failed", static_cast<int>(err));
    }

    if (!EndUpdateResourceW(hRes, FALSE)) {
        return Result::Fail("EndUpdateResourceW failed for icon update", static_cast<int>(GetLastError()));
    }
    return Result::Ok();
}

Result IconEditor::applyIcoFileToExe(const std::filesystem::path& exePath, const std::filesystem::path& icoPath) {
    auto bytesExp = readFileBytes(icoPath, 16 * 1024 * 1024);
    if (!bytesExp) return Result::Fail(bytesExp.error);
    return applyIcoBytesToExe(exePath, bytesExp.value);
}

std::vector<uint8_t> IconEditor::buildDefaultIcoBytes() {
    static constexpr uint32_t kSizes[3] = {16, 32, 48};
    std::vector<std::vector<uint8_t>> frames;
    for (uint32_t s : kSizes) frames.push_back(buildSingleBmpFrame(s));

    IcoDirHeader hdr{0, 1, 3};
    uint32_t offset = static_cast<uint32_t>(sizeof(IcoDirHeader) + 3 * sizeof(IcoDirEntryFile));
    std::vector<uint8_t> out(offset);
    std::memcpy(out.data(), &hdr, sizeof(hdr));

    for (size_t i = 0; i < 3; ++i) {
        IcoDirEntryFile fe{};
        fe.bWidth = static_cast<uint8_t>(kSizes[i]);
        fe.bHeight = static_cast<uint8_t>(kSizes[i]);
        fe.wPlanes = 1;
        fe.wBitCount = 32;
        fe.dwBytesInRes = static_cast<uint32_t>(frames[i].size());
        fe.dwImageOffset = offset;
        offset += fe.dwBytesInRes;
        std::memcpy(out.data() + sizeof(IcoDirHeader) + i * sizeof(IcoDirEntryFile), &fe, sizeof(fe));
    }
    for (const auto& f : frames) {
        out.insert(out.end(), f.begin(), f.end());
    }
    return out;
}

} // namespace dp
