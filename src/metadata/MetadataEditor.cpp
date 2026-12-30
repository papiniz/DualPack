#include "metadata/MetadataEditor.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

namespace dp {

const char* executionLevelName(ExecutionLevel lvl) {
    return (lvl == ExecutionLevel::RequireAdministrator) ? "requireAdministrator" : "asInvoker";
}

ExecutionLevel executionLevelFromName(const std::string& name) {
    if (name == "requireAdministrator") return ExecutionLevel::RequireAdministrator;
    return ExecutionLevel::AsInvoker;
}

namespace {

void padTo4(std::vector<uint8_t>& buf) {
    while (buf.size() % 4 != 0) buf.push_back(0);
}

void appendU16(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}

void appendWStringNull(std::vector<uint8_t>& buf, const std::wstring& s) {
    for (wchar_t ch : s) {
        appendU16(buf, static_cast<uint16_t>(ch));
    }
    appendU16(buf, 0);
}

size_t beginVersionNode(std::vector<uint8_t>& buf, uint16_t wValueLength, uint16_t wType, const std::wstring& key) {
    padTo4(buf);
    size_t start = buf.size();
    appendU16(buf, 0);           // wLength placeholder
    appendU16(buf, wValueLength);
    appendU16(buf, wType);
    appendWStringNull(buf, key);
    padTo4(buf);
    return start;
}

void endVersionNode(std::vector<uint8_t>& buf, size_t startOffset) {
    uint16_t totalLen = static_cast<uint16_t>(buf.size() - startOffset);
    buf[startOffset] = static_cast<uint8_t>(totalLen & 0xFF);
    buf[startOffset + 1] = static_cast<uint8_t>((totalLen >> 8) & 0xFF);
}

void parseVersionQuad(const std::string& ver, uint16_t& a, uint16_t& b, uint16_t& c, uint16_t& d) {
    unsigned p1 = 1, p2 = 0, p3 = 0, p4 = 0;
    std::sscanf(ver.c_str(), "%u.%u.%u.%u", &p1, &p2, &p3, &p4);
    a = static_cast<uint16_t>(std::min(p1, 65535u));
    b = static_cast<uint16_t>(std::min(p2, 65535u));
    c = static_cast<uint16_t>(std::min(p3, 65535u));
    d = static_cast<uint16_t>(std::min(p4, 65535u));
}

void appendStringEntry(std::vector<uint8_t>& buf, const std::wstring& key, const std::wstring& val) {
    uint16_t valWords = static_cast<uint16_t>(val.size() + 1);
    size_t node = beginVersionNode(buf, valWords, 1 /* text */, key);
    appendWStringNull(buf, val);
    endVersionNode(buf, node);
}

BOOL CALLBACK enumVerLangProc(HMODULE, LPCWSTR, LPCWSTR, WORD wLanguage, LONG_PTR lParam) {
    auto* langs = reinterpret_cast<std::vector<WORD>*>(lParam);
    langs->push_back(wLanguage);
    return TRUE;
}

} // namespace

Json ExeMetadata::toJson() const {
    Json j = Json::object();
    j["productName"] = productName;
    j["fileDescription"] = fileDescription;
    j["companyName"] = companyName;
    j["internalName"] = internalName;
    j["originalFilename"] = originalFilename;
    j["productVersion"] = productVersion;
    j["fileVersion"] = fileVersion;
    j["copyright"] = copyright;
    j["legalTrademarks"] = legalTrademarks;
    j["comments"] = comments;
    j["languageId"] = static_cast<int64_t>(languageId);
    j["codePage"] = static_cast<int64_t>(codePage);
    return j;
}

ExeMetadata ExeMetadata::fromJson(const Json& j) {
    ExeMetadata m;
    if (!j.isObject()) return m;
    if (j.contains("productName")) m.productName = j["productName"].asString();
    if (j.contains("fileDescription")) m.fileDescription = j["fileDescription"].asString();
    if (j.contains("companyName")) m.companyName = j["companyName"].asString();
    if (j.contains("internalName")) m.internalName = j["internalName"].asString();
    if (j.contains("originalFilename")) m.originalFilename = j["originalFilename"].asString();
    if (j.contains("productVersion")) m.productVersion = j["productVersion"].asString();
    if (j.contains("fileVersion")) m.fileVersion = j["fileVersion"].asString();
    if (j.contains("copyright")) m.copyright = j["copyright"].asString();
    if (j.contains("legalTrademarks")) m.legalTrademarks = j["legalTrademarks"].asString();
    if (j.contains("comments")) m.comments = j["comments"].asString();
    if (j.contains("languageId")) m.languageId = static_cast<uint16_t>(j["languageId"].asInt(0x0409));
    if (j.contains("codePage")) m.codePage = static_cast<uint16_t>(j["codePage"].asInt(0x04B0));
    return m;
}

Expected<ExeMetadata> MetadataEditor::readMetadata(const std::filesystem::path& pePath) {
    DWORD dummy = 0;
    DWORD sz = GetFileVersionInfoSizeW(pePath.c_str(), &dummy);
    if (sz == 0) {
        return Expected<ExeMetadata>::Fail("No VERSIONINFO resource present");
    }
    std::vector<uint8_t> buf(sz);
    if (!GetFileVersionInfoW(pePath.c_str(), 0, sz, buf.data())) {
        return Expected<ExeMetadata>::Fail("GetFileVersionInfoW failed");
    }

    ExeMetadata meta;
    VS_FIXEDFILEINFO* ffi = nullptr;
    UINT ffiLen = 0;
    if (VerQueryValueW(buf.data(), L"\\", reinterpret_cast<LPVOID*>(&ffi), &ffiLen) && ffi && ffiLen >= sizeof(VS_FIXEDFILEINFO)) {
        char verBuf[64];
        std::snprintf(verBuf, sizeof(verBuf), "%u.%u.%u.%u",
                      HIWORD(ffi->dwFileVersionMS), LOWORD(ffi->dwFileVersionMS),
                      HIWORD(ffi->dwFileVersionLS), LOWORD(ffi->dwFileVersionLS));
        meta.fileVersion = verBuf;
        std::snprintf(verBuf, sizeof(verBuf), "%u.%u.%u.%u",
                      HIWORD(ffi->dwProductVersionMS), LOWORD(ffi->dwProductVersionMS),
                      HIWORD(ffi->dwProductVersionLS), LOWORD(ffi->dwProductVersionLS));
        meta.productVersion = verBuf;
    }

    struct LangCp { WORD lang; WORD cp; };
    LangCp* trans = nullptr;
    UINT transLen = 0;
    if (VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation", reinterpret_cast<LPVOID*>(&trans), &transLen) &&
        trans && transLen >= sizeof(LangCp)) {
        meta.languageId = trans[0].lang;
        meta.codePage = trans[0].cp;
    }

    wchar_t subBlockPrefix[32];
    std::swprintf(subBlockPrefix, std::size(subBlockPrefix), L"\\StringFileInfo\\%04x%04x\\", meta.languageId, meta.codePage);

    auto queryStr = [&](const wchar_t* name, std::string& dst) {
        std::wstring path = std::wstring(subBlockPrefix) + name;
        LPWSTR val = nullptr;
        UINT len = 0;
        if (VerQueryValueW(buf.data(), path.c_str(), reinterpret_cast<LPVOID*>(&val), &len) && val && len > 0) {
            dst = wideToUtf8(std::wstring(val));
        } else {
            dst.clear();
        }
    };

    queryStr(L"ProductName", meta.productName);
    queryStr(L"FileDescription", meta.fileDescription);
    queryStr(L"CompanyName", meta.companyName);
    queryStr(L"InternalName", meta.internalName);
    queryStr(L"OriginalFilename", meta.originalFilename);
    queryStr(L"ProductVersion", meta.productVersion);
    queryStr(L"FileVersion", meta.fileVersion);
    queryStr(L"LegalCopyright", meta.copyright);
    queryStr(L"LegalTrademarks", meta.legalTrademarks);
    queryStr(L"Comments", meta.comments);

    return Expected<ExeMetadata>::Ok(std::move(meta));
}

bool MetadataEditor::verifyMetadataEquals(const ExeMetadata& expected, const ExeMetadata& actual, std::string& mismatchDetail) {
    auto check = [&](const char* field, const std::string& a, const std::string& b) {
        if (a != b) {
            mismatchDetail = std::string(field) + " mismatch (expected '" + a + "', got '" + b + "')";
            return false;
        }
        return true;
    };
    if (!check("ProductName", expected.productName, actual.productName)) return false;
    if (!check("FileDescription", expected.fileDescription, actual.fileDescription)) return false;
    if (!check("CompanyName", expected.companyName, actual.companyName)) return false;
    if (!check("InternalName", expected.internalName, actual.internalName)) return false;
    if (!check("OriginalFilename", expected.originalFilename, actual.originalFilename)) return false;
    if (!check("ProductVersion", expected.productVersion, actual.productVersion)) return false;
    if (!check("FileVersion", expected.fileVersion, actual.fileVersion)) return false;
    if (!check("LegalCopyright", expected.copyright, actual.copyright)) return false;
    if (!check("LegalTrademarks", expected.legalTrademarks, actual.legalTrademarks)) return false;
    if (!check("Comments", expected.comments, actual.comments)) return false;
    if (expected.languageId != actual.languageId) {
        mismatchDetail = "LanguageId mismatch";
        return false;
    }
    if (expected.codePage != actual.codePage) {
        mismatchDetail = "CodePage mismatch";
        return false;
    }
    return true;
}

std::vector<uint8_t> MetadataEditor::buildVersionInfoBlob(const ExeMetadata& meta) {
    uint16_t fv1, fv2, fv3, fv4, pv1, pv2, pv3, pv4;
    parseVersionQuad(meta.fileVersion, fv1, fv2, fv3, fv4);
    parseVersionQuad(meta.productVersion, pv1, pv2, pv3, pv4);

    VS_FIXEDFILEINFO ffi{};
    ffi.dwSignature = VS_FFI_SIGNATURE;
    ffi.dwStrucVersion = VS_FFI_STRUCVERSION;
    ffi.dwFileVersionMS = MAKELONG(fv2, fv1);
    ffi.dwFileVersionLS = MAKELONG(fv4, fv3);
    ffi.dwProductVersionMS = MAKELONG(pv2, pv1);
    ffi.dwProductVersionLS = MAKELONG(pv4, pv3);
    ffi.dwFileFlagsMask = VS_FFI_FILEFLAGSMASK;
    ffi.dwFileFlags = 0;
    ffi.dwFileOS = VOS_NT_WINDOWS32;
    ffi.dwFileType = VFT_APP;
    ffi.dwFileSubtype = VFT2_UNKNOWN;

    std::vector<uint8_t> out;
    size_t root = beginVersionNode(out, sizeof(VS_FIXEDFILEINFO), 0 /* binary */, L"VS_VERSION_INFO");
    const uint8_t* ffiPtr = reinterpret_cast<const uint8_t*>(&ffi);
    out.insert(out.end(), ffiPtr, ffiPtr + sizeof(VS_FIXEDFILEINFO));

    size_t sfi = beginVersionNode(out, 0, 1, L"StringFileInfo");
    wchar_t langCpStr[16];
    std::swprintf(langCpStr, std::size(langCpStr), L"%04x%04x", meta.languageId, meta.codePage);
    size_t strTable = beginVersionNode(out, 0, 1, langCpStr);

    appendStringEntry(out, L"Comments", utf8ToWide(meta.comments));
    appendStringEntry(out, L"CompanyName", utf8ToWide(meta.companyName));
    appendStringEntry(out, L"FileDescription", utf8ToWide(meta.fileDescription));
    appendStringEntry(out, L"FileVersion", utf8ToWide(meta.fileVersion));
    appendStringEntry(out, L"InternalName", utf8ToWide(meta.internalName));
    appendStringEntry(out, L"LegalCopyright", utf8ToWide(meta.copyright));
    appendStringEntry(out, L"LegalTrademarks", utf8ToWide(meta.legalTrademarks));
    appendStringEntry(out, L"OriginalFilename", utf8ToWide(meta.originalFilename));
    appendStringEntry(out, L"ProductName", utf8ToWide(meta.productName));
    appendStringEntry(out, L"ProductVersion", utf8ToWide(meta.productVersion));

    padTo4(out);
    endVersionNode(out, strTable);
    endVersionNode(out, sfi);

    size_t vfi = beginVersionNode(out, 0, 1, L"VarFileInfo");
    size_t trans = beginVersionNode(out, 4, 0 /* binary */, L"Translation");
    appendU16(out, meta.languageId);
    appendU16(out, meta.codePage);
    endVersionNode(out, trans);
    endVersionNode(out, vfi);

    padTo4(out);
    endVersionNode(out, root);
    return out;
}

Result MetadataEditor::writeMetadata(const std::filesystem::path& exePath, const ExeMetadata& meta) {
    auto blob = buildVersionInfoBlob(meta);

    std::vector<WORD> existingLangs;
    if (HMODULE hMod = LoadLibraryExW(exePath.c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE)) {
        EnumResourceLanguagesW(hMod, RT_VERSION, MAKEINTRESOURCEW(1), enumVerLangProc, reinterpret_cast<LONG_PTR>(&existingLangs));
        FreeLibrary(hMod);
    }

    HANDLE hRes = BeginUpdateResourceW(exePath.c_str(), FALSE);
    if (!hRes) {
        return Result::Fail("BeginUpdateResourceW failed", static_cast<int>(GetLastError()));
    }

    for (WORD lang : existingLangs) {
        if (lang != meta.languageId) {
            UpdateResourceW(hRes, RT_VERSION, MAKEINTRESOURCEW(1), lang, nullptr, 0);
        }
    }

    if (!UpdateResourceW(hRes, RT_VERSION, MAKEINTRESOURCEW(1), meta.languageId,
                         blob.data(), static_cast<DWORD>(blob.size()))) {
        DWORD err = GetLastError();
        EndUpdateResourceW(hRes, TRUE);
        return Result::Fail("UpdateResourceW(RT_VERSION) failed", static_cast<int>(err));
    }

    if (!EndUpdateResourceW(hRes, FALSE)) {
        return Result::Fail("EndUpdateResourceW failed", static_cast<int>(GetLastError()));
    }

    // Immediate API readback check
    auto readBack = readMetadata(exePath);
    if (!readBack) {
        return Result::Fail("VERSIONINFO readback failed after write: " + readBack.error);
    }
    std::string mismatch;
    if (!verifyMetadataEquals(meta, readBack.value, mismatch)) {
        return Result::Fail("VERSIONINFO post-write verification failed: " + mismatch);
    }
    return Result::Ok();
}

Result MetadataEditor::writeExecutionManifest(const std::filesystem::path& exePath, ExecutionLevel level) {
    const std::string lvlStr = executionLevelName(level);
    const std::string xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\r\n"
        "    <security>\r\n"
        "      <requestedPrivileges>\r\n"
        "        <requestedExecutionLevel level=\"" + lvlStr + "\" uiAccess=\"false\"/>\r\n"
        "      </requestedPrivileges>\r\n"
        "    </security>\r\n"
        "  </trustInfo>\r\n"
        "</assembly>\r\n";

    std::vector<WORD> existingLangs;
    if (HMODULE hMod = LoadLibraryExW(exePath.c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE)) {
        EnumResourceLanguagesW(hMod, RT_MANIFEST, MAKEINTRESOURCEW(1), enumVerLangProc, reinterpret_cast<LONG_PTR>(&existingLangs));
        FreeLibrary(hMod);
    }

    HANDLE hRes = BeginUpdateResourceW(exePath.c_str(), FALSE);
    if (!hRes) {
        return Result::Fail("BeginUpdateResourceW failed for RT_MANIFEST", static_cast<int>(GetLastError()));
    }
    for (WORD lang : existingLangs) {
        if (lang != 0x0409) {
            UpdateResourceW(hRes, RT_MANIFEST, MAKEINTRESOURCEW(1), lang, nullptr, 0);
        }
    }
    if (!UpdateResourceW(hRes, RT_MANIFEST, MAKEINTRESOURCEW(1), 0x0409,
                         const_cast<char*>(xml.data()), static_cast<DWORD>(xml.size()))) {
        DWORD err = GetLastError();
        EndUpdateResourceW(hRes, TRUE);
        return Result::Fail("UpdateResourceW(RT_MANIFEST) failed", static_cast<int>(err));
    }
    if (!EndUpdateResourceW(hRes, FALSE)) {
        return Result::Fail("EndUpdateResourceW(RT_MANIFEST) failed", static_cast<int>(GetLastError()));
    }
    return Result::Ok();
}

} // namespace dp
