#include "pe/PeAnalyzer.hpp"
#include "core/Paths.hpp"
#include "crypto/CryptoEngine.hpp"

#include <Windows.h>
#include <algorithm>
#include <array>
#include <cstring>

namespace dp {

namespace {

template <typename T>
bool readStruct(const uint8_t* data, size_t total, size_t offset, T& out) {
    if (offset > total || sizeof(T) > total - offset) return false;
    std::memcpy(&out, data + offset, sizeof(T));
    return true;
}

std::string readCStringSafe(const uint8_t* data, size_t total, size_t offset, size_t maxLen = 256) {
    if (offset >= total) return {};
    size_t len = 0;
    while (offset + len < total && len < maxLen && data[offset + len] != 0) {
        ++len;
    }
    return std::string(reinterpret_cast<const char*>(data + offset), len);
}

const char* machineName(uint16_t machine) {
    switch (machine) {
        case IMAGE_FILE_MACHINE_I386: return "x86";
        case IMAGE_FILE_MACHINE_AMD64: return "x64";
        case IMAGE_FILE_MACHINE_ARM64: return "ARM64";
        case IMAGE_FILE_MACHINE_ARMNT: return "ARM32";
        default: return "Unknown";
    }
}

const char* subsystemName(uint16_t sub) {
    switch (sub) {
        case IMAGE_SUBSYSTEM_NATIVE: return "Native (Driver)";
        case IMAGE_SUBSYSTEM_WINDOWS_GUI: return "Windows GUI";
        case IMAGE_SUBSYSTEM_WINDOWS_CUI: return "Windows Console";
        case IMAGE_SUBSYSTEM_EFI_APPLICATION: return "EFI Application";
        default: return "Other";
    }
}

const char* directoryName(size_t idx) {
    switch (idx) {
        case IMAGE_DIRECTORY_ENTRY_EXPORT: return "Export Directory";
        case IMAGE_DIRECTORY_ENTRY_IMPORT: return "Import Directory";
        case IMAGE_DIRECTORY_ENTRY_RESOURCE: return "Resource Directory";
        case IMAGE_DIRECTORY_ENTRY_EXCEPTION: return "Exception Directory (.pdata)";
        case IMAGE_DIRECTORY_ENTRY_SECURITY: return "Security (Authenticode)";
        case IMAGE_DIRECTORY_ENTRY_BASERELOC: return "Base Relocation (.reloc)";
        case IMAGE_DIRECTORY_ENTRY_DEBUG: return "Debug Directory";
        case IMAGE_DIRECTORY_ENTRY_TLS: return "TLS Directory";
        case IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG: return "Load Config Directory";
        default: return "Directory";
    }
}

std::string classifySection(const PeSectionInfo& sec) {
    if (sec.name == ".dpvm") {
        if (sec.entropy >= 7.0) return "DPKG/DPVM Container (compressed/encrypted)";
        return "DPKG/DPVM Container";
    }
    if (sec.name == ".rsrc") {
        if (sec.entropy >= 7.0) return "Resource Data (compressed PNG/icon frames)";
        return "Resource Data";
    }
    if (sec.name == ".text") {
        if (sec.entropy >= 7.2) return "High-Entropy Code";
        return "Normal Code";
    }
    if (sec.name == ".reloc") return "Base Relocations";
    if (sec.name == ".pdata") return "Exception Metadata";
    if (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) return "Executable Section";
    if (sec.entropy >= 7.2) return "High-Entropy Data";
    return "Normal Data";
}

bool validateResourceTree(
    const uint8_t* data,
    size_t fileSize,
    uint32_t rsrcBaseOff,
    uint32_t rsrcMaxSpan,
    uint32_t dirOffset,
    int depth,
    uint32_t rootTypeId,
    const std::vector<PeSectionInfo>& sections,
    PeAnalysisReport& rep) {
    if (depth > 4) return false;
    if (dirOffset > rsrcMaxSpan || sizeof(IMAGE_RESOURCE_DIRECTORY) > rsrcMaxSpan - dirOffset) return false;

    IMAGE_RESOURCE_DIRECTORY dir{};
    if (!readStruct(data, fileSize, static_cast<size_t>(rsrcBaseOff) + dirOffset, dir)) return false;

    uint32_t totalEntries = static_cast<uint32_t>(dir.NumberOfNamedEntries) + dir.NumberOfIdEntries;
    if (totalEntries > 4096) return false;
    size_t entriesStart = static_cast<size_t>(dirOffset) + sizeof(IMAGE_RESOURCE_DIRECTORY);
    if (entriesStart + totalEntries * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY) > rsrcMaxSpan) return false;

    for (uint32_t i = 0; i < totalEntries; ++i) {
        IMAGE_RESOURCE_DIRECTORY_ENTRY ent{};
        if (!readStruct(data, fileSize, static_cast<size_t>(rsrcBaseOff) + entriesStart + i * sizeof(ent), ent)) {
            return false;
        }
        uint32_t curType = (depth == 0 && !ent.NameIsString) ? ent.Id : rootTypeId;
        if (depth == 0 && !ent.NameIsString) {
            if (ent.Id == 16) rep.hasVersionResource = true;      // RT_VERSION
            if (ent.Id == 14) rep.hasIconResource = true;         // RT_GROUP_ICON
            if (ent.Id == 24) rep.hasManifestResource = true;     // RT_MANIFEST
        }

        if (ent.DataIsDirectory) {
            if (!validateResourceTree(data, fileSize, rsrcBaseOff, rsrcMaxSpan, ent.OffsetToDirectory, depth + 1, curType, sections, rep)) {
                return false;
            }
        } else {
            if (ent.OffsetToData > rsrcMaxSpan || sizeof(IMAGE_RESOURCE_DATA_ENTRY) > rsrcMaxSpan - ent.OffsetToData) {
                return false;
            }
            IMAGE_RESOURCE_DATA_ENTRY leaf{};
            if (!readStruct(data, fileSize, static_cast<size_t>(rsrcBaseOff) + ent.OffsetToData, leaf)) {
                return false;
            }
            uint32_t leafOff = PeAnalyzer::rvaToFileOffset(sections, leaf.OffsetToData);
            if (leafOff == 0 || static_cast<uint64_t>(leafOff) + leaf.Size > fileSize) {
                return false;
            }
            ++rep.resourceLeafCount;

            if (curType == 24 && leaf.Size > 0 && leaf.Size < 65536) {
                std::string xml(reinterpret_cast<const char*>(data + leafOff), leaf.Size);
                if (xml.find("requireAdministrator") != std::string::npos) {
                    rep.manifestExecutionLevel = "requireAdministrator";
                } else if (xml.find("highestAvailable") != std::string::npos) {
                    rep.manifestExecutionLevel = "highestAvailable";
                } else if (xml.find("asInvoker") != std::string::npos) {
                    rep.manifestExecutionLevel = "asInvoker";
                }
            }
        }
    }
    return true;
}

} // namespace

uint32_t PeAnalyzer::rvaToFileOffset(const std::vector<PeSectionInfo>& sections, uint32_t rva) {
    for (const auto& s : sections) {
        uint32_t span = std::max(s.virtualSize, s.rawSize);
        if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
            uint32_t delta = rva - s.virtualAddress;
            if (delta < s.rawSize) {
                return s.rawOffset + delta;
            }
            return 0;
        }
    }
    return 0;
}

uint32_t PeAnalyzer::computePeCheckSum(const uint8_t* data, size_t size, size_t checkSumFieldOffset) {
    uint64_t sum = 0;
    for (size_t i = 0; i + 1 < size; i += 2) {
        if (i == checkSumFieldOffset || i == checkSumFieldOffset + 2) continue;
        uint16_t word = static_cast<uint16_t>(data[i]) | (static_cast<uint16_t>(data[i + 1]) << 8);
        sum += word;
        if (sum > 0xFFFF) sum = (sum & 0xFFFF) + (sum >> 16);
    }
    if (size % 2 == 1) {
        sum += data[size - 1];
        if (sum > 0xFFFF) sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<uint32_t>(sum + size);
}

std::string PeAnalyzer::characteristicsToString(uint32_t ch) {
    std::string s;
    if (ch & IMAGE_SCN_CNT_CODE) s += "CODE ";
    if (ch & IMAGE_SCN_CNT_INITIALIZED_DATA) s += "DATA ";
    if (ch & IMAGE_SCN_CNT_UNINITIALIZED_DATA) s += "BSS ";
    if (ch & IMAGE_SCN_MEM_READ) s += "R";
    if (ch & IMAGE_SCN_MEM_WRITE) s += "W";
    if (ch & IMAGE_SCN_MEM_EXECUTE) s += "X";
    if (ch & IMAGE_SCN_MEM_DISCARDABLE) s += " DISCARD";
    if (!s.empty() && s.back() == ' ') s.pop_back();
    return s;
}

PeAnalysisReport PeAnalyzer::analyzeFile(const std::filesystem::path& path) {
    auto bytes = readFileBytes(path);
    if (!bytes) {
        PeAnalysisReport r;
        r.error = bytes.error;
        return r;
    }
    return analyzeBuffer(bytes.value.data(), bytes.value.size());
}

PeAnalysisReport PeAnalyzer::analyzeBuffer(const uint8_t* data, size_t size) {
    PeAnalysisReport r;
    r.diskFileSize = size;
    if (!data || size < sizeof(IMAGE_DOS_HEADER)) {
        r.error = "File too small for DOS header";
        return r;
    }
    r.overallEntropy = CryptoEngine::computeShannonEntropy(data, size);

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, data, sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) {
        r.error = "Invalid DOS MZ signature";
        return r;
    }
    if (dos.e_lfanew < 0 || static_cast<size_t>(dos.e_lfanew) + 4 + sizeof(IMAGE_FILE_HEADER) > size) {
        r.error = "Invalid e_lfanew offset";
        return r;
    }

    size_t ntOffset = static_cast<size_t>(dos.e_lfanew);
    uint32_t peSig = 0;
    std::memcpy(&peSig, data + ntOffset, sizeof(peSig));
    if (peSig != IMAGE_NT_SIGNATURE) {
        r.error = "Invalid PE\\0\\0 signature";
        return r;
    }

    IMAGE_FILE_HEADER fh{};
    std::memcpy(&fh, data + ntOffset + 4, sizeof(fh));
    r.architecture = machineName(fh.Machine);
    r.isDll = (fh.Characteristics & IMAGE_FILE_DLL) != 0;
    r.timeDateStamp = fh.TimeDateStamp;

    size_t optOffset = ntOffset + 4 + sizeof(IMAGE_FILE_HEADER);
    uint16_t optMagic = 0;
    if (!readStruct(data, size, optOffset, optMagic)) {
        r.error = "Missing PE optional header";
        return r;
    }

    std::vector<IMAGE_DATA_DIRECTORY> rawDirs;
    size_t checkSumOffset = 0;

    if (optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64 opt{};
        if (!readStruct(data, size, optOffset, opt)) {
            r.error = "Truncated PE32+ optional header";
            return r;
        }
        r.isPe32Plus = true;
        r.subsystem = subsystemName(opt.Subsystem);
        r.isDriver = (opt.Subsystem == IMAGE_SUBSYSTEM_NATIVE);
        r.imageBase = opt.ImageBase;
        r.entryPointRva = opt.AddressOfEntryPoint;
        r.sectionAlignment = opt.SectionAlignment;
        r.fileAlignment = opt.FileAlignment;
        r.sizeOfImage = opt.SizeOfImage;
        r.sizeOfHeaders = opt.SizeOfHeaders;
        r.sizeOfInitializedData = opt.SizeOfInitializedData;
        r.headerCheckSum = opt.CheckSum;
        checkSumOffset = optOffset + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
        uint32_t dirCount = std::min<uint32_t>(opt.NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        rawDirs.assign(opt.DataDirectory, opt.DataDirectory + dirCount);
    } else if (optMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        IMAGE_OPTIONAL_HEADER32 opt{};
        if (!readStruct(data, size, optOffset, opt)) {
            r.error = "Truncated PE32 optional header";
            return r;
        }
        r.isPe32Plus = false;
        r.subsystem = subsystemName(opt.Subsystem);
        r.isDriver = (opt.Subsystem == IMAGE_SUBSYSTEM_NATIVE);
        r.imageBase = opt.ImageBase;
        r.entryPointRva = opt.AddressOfEntryPoint;
        r.sectionAlignment = opt.SectionAlignment;
        r.fileAlignment = opt.FileAlignment;
        r.sizeOfImage = opt.SizeOfImage;
        r.sizeOfHeaders = opt.SizeOfHeaders;
        r.sizeOfInitializedData = opt.SizeOfInitializedData;
        r.headerCheckSum = opt.CheckSum;
        checkSumOffset = optOffset + offsetof(IMAGE_OPTIONAL_HEADER32, CheckSum);
        uint32_t dirCount = std::min<uint32_t>(opt.NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        rawDirs.assign(opt.DataDirectory, opt.DataDirectory + dirCount);
    } else {
        r.error = "Unsupported OptionalHeader magic";
        return r;
    }

    if (checkSumOffset > 0) {
        r.computedCheckSum = computePeCheckSum(data, size, checkSumOffset);
        r.checkSumMatches = (r.headerCheckSum != 0 && r.headerCheckSum == r.computedCheckSum);
    }

    static constexpr std::array<size_t, 9> kInterestingDirs = {
        IMAGE_DIRECTORY_ENTRY_EXPORT,
        IMAGE_DIRECTORY_ENTRY_IMPORT,
        IMAGE_DIRECTORY_ENTRY_RESOURCE,
        IMAGE_DIRECTORY_ENTRY_EXCEPTION,
        IMAGE_DIRECTORY_ENTRY_SECURITY,
        IMAGE_DIRECTORY_ENTRY_BASERELOC,
        IMAGE_DIRECTORY_ENTRY_DEBUG,
        IMAGE_DIRECTORY_ENTRY_TLS,
        IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG
    };
    for (size_t idx : kInterestingDirs) {
        PeDirectoryInfo d;
        d.name = directoryName(idx);
        if (idx < rawDirs.size() && rawDirs[idx].VirtualAddress != 0 && rawDirs[idx].Size != 0) {
            d.virtualAddress = rawDirs[idx].VirtualAddress;
            d.size = rawDirs[idx].Size;
            d.present = true;
            if (idx == IMAGE_DIRECTORY_ENTRY_SECURITY) r.hasAuthenticodeTable = true;
        }
        r.directories.push_back(std::move(d));
    }

    size_t secTableOffset = optOffset + fh.SizeOfOptionalHeader;
    if (secTableOffset + static_cast<size_t>(fh.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER) > size) {
        r.error = "Section table extends past end of file";
        return r;
    }

    bool secConsistent = (fh.NumberOfSections > 0 && r.sectionAlignment > 0 && r.fileAlignment > 0);
    uint32_t prevVaEnd = 0;
    uint32_t prevRawEnd = 0;

    for (uint16_t i = 0; i < fh.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sh{};
        std::memcpy(&sh, data + secTableOffset + static_cast<size_t>(i) * sizeof(IMAGE_SECTION_HEADER), sizeof(sh));
        char nameBuf[9]{};
        std::memcpy(nameBuf, sh.Name, 8);

        PeSectionInfo sec;
        sec.name = nameBuf;
        sec.virtualSize = sh.Misc.VirtualSize;
        sec.virtualAddress = sh.VirtualAddress;
        sec.rawSize = sh.SizeOfRawData;
        sec.rawOffset = sh.PointerToRawData;
        sec.characteristics = sh.Characteristics;

        if ((sec.virtualAddress % r.sectionAlignment) != 0) {
            sec.integrityStatus = "unaligned_va";
            secConsistent = false;
        }
        if (sec.rawSize > 0 && (sec.rawOffset % r.fileAlignment) != 0) {
            sec.integrityStatus = "unaligned_raw";
            secConsistent = false;
        }
        if (sec.virtualAddress < prevVaEnd) {
            sec.integrityStatus = "overlapping_va";
            secConsistent = false;
        }
        if (sec.rawSize > 0 && sec.rawOffset < prevRawEnd) {
            sec.integrityStatus = "overlapping_raw";
            secConsistent = false;
        }
        prevVaEnd = sec.virtualAddress + std::max(sec.virtualSize, sec.rawSize);
        if (sec.rawSize > 0) prevRawEnd = sec.rawOffset + sec.rawSize;

        if (sec.rawSize > 0) {
            if (static_cast<uint64_t>(sec.rawOffset) + sec.rawSize > size) {
                sec.integrityStatus = "truncated_raw_bounds";
                secConsistent = false;
                r.warnings.push_back("Section " + sec.name + " raw data exceeds file size");
            } else {
                sec.entropy = CryptoEngine::computeShannonEntropy(data + sec.rawOffset, sec.rawSize);
                if (sec.name == ".text" || sec.name == ".rsrc") {
                    auto shExp = CryptoEngine::sha256(data + sec.rawOffset, sec.rawSize);
                    if (shExp) {
                        uint64_t h64 = 0;
                        for (int b = 0; b < 8; ++b) h64 |= (static_cast<uint64_t>(shExp.value[b]) << (b * 8));
                        if (sec.name == ".text") r.codeSectionHash64 = h64;
                        else r.rsrcSectionHash64 = h64;
                    }
                }
            }
        }
        if (sec.virtualAddress + sec.virtualSize > r.sizeOfImage) {
            sec.integrityStatus = "exceeds_size_of_image";
            secConsistent = false;
        }
        if (sec.name == ".dpvm") {
            r.hasCustomVmSection = true;
            if ((sec.characteristics & IMAGE_SCN_MEM_EXECUTE) && (sec.characteristics & IMAGE_SCN_MEM_WRITE)) {
                sec.integrityStatus = "wx_section_anomaly";
                secConsistent = false;
            }
        }
        sec.classification = classifySection(sec);
        r.sections.push_back(std::move(sec));
    }
    r.sectionTableConsistent = secConsistent;

    // Parse Imports
    r.importTableValid = true;
    if (IMAGE_DIRECTORY_ENTRY_IMPORT < rawDirs.size() && rawDirs[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress != 0) {
        uint32_t impOff = rvaToFileOffset(r.sections, rawDirs[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        if (impOff == 0) {
            r.importTableValid = false;
        } else {
            for (size_t idx = 0; idx < 256; ++idx) {
                IMAGE_IMPORT_DESCRIPTOR desc{};
                if (!readStruct(data, size, impOff + idx * sizeof(IMAGE_IMPORT_DESCRIPTOR), desc)) {
                    r.importTableValid = false;
                    break;
                }
                if (desc.Name == 0 && desc.FirstThunk == 0) break;

                uint32_t nameOff = rvaToFileOffset(r.sections, desc.Name);
                if (nameOff == 0) {
                    r.importTableValid = false;
                    continue;
                }

                PeImportEntry entry;
                entry.dllName = readCStringSafe(data, size, nameOff);

                uint32_t thunkRva = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
                uint32_t thunkOff = rvaToFileOffset(r.sections, thunkRva);
                if (thunkOff != 0) {
                    for (size_t f = 0; f < 512; ++f) {
                        if (r.isPe32Plus) {
                            uint64_t val = 0;
                            if (!readStruct(data, size, thunkOff + f * 8, val) || val == 0) break;
                            if (val & IMAGE_ORDINAL_FLAG64) {
                                entry.functions.push_back("Ordinal#" + std::to_string(val & 0xFFFF));
                            } else {
                                uint32_t ibnOff = rvaToFileOffset(r.sections, static_cast<uint32_t>(val & 0x7FFFFFFF));
                                if (ibnOff != 0 && ibnOff + 2 < size) {
                                    entry.functions.push_back(readCStringSafe(data, size, ibnOff + 2));
                                }
                            }
                        } else {
                            uint32_t val = 0;
                            if (!readStruct(data, size, thunkOff + f * 4, val) || val == 0) break;
                            if (val & IMAGE_ORDINAL_FLAG32) {
                                entry.functions.push_back("Ordinal#" + std::to_string(val & 0xFFFF));
                            } else {
                                uint32_t ibnOff = rvaToFileOffset(r.sections, val);
                                if (ibnOff != 0 && ibnOff + 2 < size) {
                                    entry.functions.push_back(readCStringSafe(data, size, ibnOff + 2));
                                }
                            }
                        }
                    }
                }
                r.imports.push_back(std::move(entry));
            }
        }
    }

    // Parse Exports
    if (IMAGE_DIRECTORY_ENTRY_EXPORT < rawDirs.size() && rawDirs[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress != 0) {
        uint32_t expOff = rvaToFileOffset(r.sections, rawDirs[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
        IMAGE_EXPORT_DIRECTORY expDir{};
        if (expOff != 0 && readStruct(data, size, expOff, expDir)) {
            uint32_t namesOff = rvaToFileOffset(r.sections, expDir.AddressOfNames);
            uint32_t count = std::min<uint32_t>(expDir.NumberOfNames, 256);
            if (namesOff != 0) {
                for (uint32_t i = 0; i < count; ++i) {
                    uint32_t nameRva = 0;
                    if (readStruct(data, size, namesOff + i * 4, nameRva)) {
                        uint32_t nOff = rvaToFileOffset(r.sections, nameRva);
                        if (nOff != 0) r.exportNames.push_back(readCStringSafe(data, size, nOff));
                    }
                }
            }
        }
    }

    // Parse & Validate Resource Directory Tree (.rsrc)
    if (IMAGE_DIRECTORY_ENTRY_RESOURCE < rawDirs.size() && rawDirs[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress != 0) {
        uint32_t rsrcOff = rvaToFileOffset(r.sections, rawDirs[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress);
        uint32_t rsrcMax = rawDirs[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size;
        if (rsrcOff != 0 && static_cast<uint64_t>(rsrcOff) + rsrcMax <= size) {
            r.resourceDirectoryValid = validateResourceTree(data, size, rsrcOff, rsrcMax, 0, 0, 0, r.sections, r);
        }
    }

    // Parse Debug Directory (TimeDateStamp & CodeView PDB path)
    if (IMAGE_DIRECTORY_ENTRY_DEBUG < rawDirs.size() && rawDirs[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress != 0) {
        uint32_t dbgOff = rvaToFileOffset(r.sections, rawDirs[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress);
        if (dbgOff != 0) {
            size_t count = rawDirs[IMAGE_DIRECTORY_ENTRY_DEBUG].Size / sizeof(IMAGE_DEBUG_DIRECTORY);
            for (size_t i = 0; i < std::min<size_t>(count, 8); ++i) {
                IMAGE_DEBUG_DIRECTORY dd{};
                if (!readStruct(data, size, dbgOff + i * sizeof(dd), dd)) break;
                if (r.debugTimeDateStamp == 0) r.debugTimeDateStamp = dd.TimeDateStamp;
                if (dd.Type == IMAGE_DEBUG_TYPE_CODEVIEW && dd.PointerToRawData != 0 &&
                    dd.SizeOfData > 24 && static_cast<uint64_t>(dd.PointerToRawData) + dd.SizeOfData <= size) {
                    const uint8_t* cv = data + dd.PointerToRawData;
                    if (std::memcmp(cv, "RSDS", 4) == 0) {
                        r.debugPdbPath = readCStringSafe(data, size, dd.PointerToRawData + 24, dd.SizeOfData - 24);
                    }
                }
            }
        }
    }

    r.isValidPe = true;
    return r;
}

} // namespace dp
