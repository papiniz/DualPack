#include "protection/BinarySignatureDatabase.hpp"
#include "core/Paths.hpp"
#include "crypto/CryptoEngine.hpp"

#include <algorithm>
#include <set>

namespace dp {

Json BinarySignatureEntry::toJson() const {
    Json j = Json::object();
    j["signature_id"] = signatureId;
    j["product_name"] = productName;
    j["binary_type"] = binaryType;
    j["marker_type"] = markerType;
    j["marker_pattern"] = markerPattern;
    j["expected_context"] = expectedContext;
    j["source_provenance"] = sourceProvenance;
    j["version"] = version;
    j["confidence"] = static_cast<int64_t>(confidence);
    j["verification_status"] = verificationStatus;
    j["false_positive_notes"] = falsePositiveNotes;
    return j;
}

Expected<BinarySignatureEntry> BinarySignatureEntry::fromJsonStrict(const Json& j) {
    if (!j.isObject()) return Expected<BinarySignatureEntry>::Fail("Signature entry must be an object");
    static const std::set<std::string> kAllowed = {
        "signature_id", "product_name", "binary_type", "marker_type", "marker_pattern",
        "expected_context", "source_provenance", "version", "confidence",
        "verification_status", "false_positive_notes"
    };
    for (const auto& [k, _] : j.asObject()) {
        if (!kAllowed.count(k)) return Expected<BinarySignatureEntry>::Fail("Unknown signature field: " + k);
    }

    BinarySignatureEntry e;
    e.signatureId = j["signature_id"].asString();
    e.productName = j["product_name"].asString();
    e.binaryType = j["binary_type"].asString();
    e.markerType = j["marker_type"].asString();
    e.markerPattern = j["marker_pattern"].asString();
    e.expectedContext = j["expected_context"].asString();
    e.sourceProvenance = j["source_provenance"].asString();
    e.version = j["version"].asString();
    e.verificationStatus = j["verification_status"].asString();
    e.falsePositiveNotes = j["false_positive_notes"].asString();
    int64_t conf = j["confidence"].asInt(-1);

    if (e.signatureId.empty() || e.productName.empty() || e.markerPattern.empty()) {
        return Expected<BinarySignatureEntry>::Fail("Signature entry missing required id, product_name, or marker_pattern");
    }
    if (e.markerType != "ascii" && e.markerType != "hex" && e.markerType != "registry_value") {
        return Expected<BinarySignatureEntry>::Fail("Invalid marker_type: " + e.markerType);
    }
    if (e.markerType == "hex") {
        auto parsed = CryptoEngine::fromHex(e.markerPattern);
        if (!parsed || parsed.value.size() < 4) {
            return Expected<BinarySignatureEntry>::Fail("Hex marker_pattern must be valid hex >= 4 bytes: " + e.signatureId);
        }
    }
    if (conf < 1 || conf > 100) {
        return Expected<BinarySignatureEntry>::Fail("Signature confidence must be 1..100: " + e.signatureId);
    }
    e.confidence = static_cast<uint32_t>(conf);
    return Expected<BinarySignatureEntry>::Ok(std::move(e));
}

BinarySignatureDatabase BinarySignatureDatabase::loadBuiltinVerified() {
    BinarySignatureDatabase db;
    // Every marker below was directly verified from C:\Users\bilgi\Desktop\c++protector\VMHardenedLoader
    db.entries_ = {
        {
            "VMLOADER-DRV-001", "VMHardenedLoader", "kernel_driver", "ascii",
            "VmLoader: firmware hook installation failed",
            "Kernel driver debug format string in .rdata",
            "VmwareHardenedLoader-main/VmLoader/driver.cpp (line 37)", "1.0.0",
            60, "verified_source",
            "Only present if VMLOADER_DBG_PRINT is compiled in; pair with pool tag or PnP hook string."
        },
        {
            "VMLOADER-DRV-002", "VMHardenedLoader", "kernel_driver", "ascii",
            "VmLoader: pnp hook installation failed",
            "Kernel driver debug format string in .rdata",
            "VmwareHardenedLoader-main/VmLoader/driver.cpp (line 44)", "1.0.0",
            60, "verified_source",
            "Low false-positive rate; specific to VmLoader PnP hook path."
        },
        {
            "VMLOADER-DRV-003", "VMHardenedLoader", "kernel_driver", "ascii",
            "VmLoader: symbol configuration rejected",
            "Kernel driver debug format string in .rdata",
            "VmwareHardenedLoader-main/VmLoader/driver.cpp (line 29)", "1.0.0",
            55, "verified_source",
            "Specific to VmLoaderLoadKernelSymbols failure path."
        },
        {
            "VMLOADER-DRV-004", "VMHardenedLoader", "kernel_driver", "hex",
            "56794464",
            "PoolTag 'dDyV' (little-endian 0x64447956) used by VmLoaderLoadKernelSymbols",
            "VmwareHardenedLoader-main/VmLoader/kernel_symbols.cpp (line 29)", "1.0.0",
            30, "verified_source",
            "4-byte constant alone can collide in arbitrary code; MUST be combined with >=1 other independent marker."
        },
        {
            "VMLOADER-PDB-001", "VMHardenedLoader", "pdb", "ascii",
            "VmLoaderInstallFirmwareHooks",
            "Exported/debug symbol in VmLoader.pdb or PE CodeView debug directory",
            "VMHardenedLoader/VmLoader.pdb (479,232 bytes, verified present)", "1.0.0",
            70, "verified_binary",
            "Highly specific symbol name verified directly in VmLoader.pdb."
        },
        {
            "VMLOADER-PDB-002", "VMHardenedLoader", "pdb", "ascii",
            "VmLoaderLoadKernelSymbols",
            "Debug symbol in VmLoader.pdb",
            "VMHardenedLoader/VmLoader.pdb (479,232 bytes, verified present)", "1.0.0",
            70, "verified_binary",
            "Highly specific symbol name verified directly in VmLoader.pdb."
        },
        {
            "VMLOADER-DYN-001", "VMHardenedLoader", "dyndata", "hex",
            "1400000052534131001000000300000000020000",
            "dyndata.bin 20-byte RSA1 4096-bit public key blob header paired with 512-byte dyndata.sig",
            "VMHardenedLoader/dyndata.bin (427,371 bytes, verified bytes 0..19)", "1.0.0",
            45, "verified_binary",
            "Shared with System Informer kphdyndata format; MUST be paired with service DynDataDirectory or driver marker to avoid false positives on System Informer."
        },
        {
            "VMLOADER-INF-001", "VMHardenedLoader", "inf", "ascii",
            "{bf798677-a0a7-4dcb-9d9a-76d706e009d6}",
            "INF ClassGuid in VmLoader.inf (Provider=hzqst)",
            "VmwareHardenedLoader-main/VmLoader/VmLoader.inf (lines 8-9)", "1.0.0",
            55, "verified_source",
            "Specific GUID declared by VmLoader.inf."
        },
        {
            "VMLOADER-REG-001", "VMHardenedLoader", "registry_service", "registry_value",
            "DynDataDirectory",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\<service>\\Parameters\\DynDataDirectory",
            "VMHardenedLoader/install.ps1 (lines 74-76)", "1.0.0",
            50, "verified_source",
            "Service-name-independent parameter; pair with dyndata.bin/driver inspection to confirm."
        },
        // Verified markers from mrexodia/TitanHide (https://github.com/mrexodia/TitanHide)
        {
            "TITANHIDE-DRV-001", "TitanHide", "kernel_driver", "ascii",
            "[TITANHIDE]",
            "Debug log prefix in TitanHide.cpp / hooks.cpp / hider.cpp",
            "github.com/mrexodia/TitanHide (Log(\"[TITANHIDE] ...\"))", "upstream",
            70, "verified_source",
            "Filename-independent; note TitanHide randomizes kernel pool tags in _global.cpp so pool-tag scanning is not used."
        },
        {
            "TITANHIDE-DRV-002", "TitanHide", "kernel_driver", "hex",
            "5C004400650076006900630065005C0054006900740061006E004800690064006500",
            "UTF-16LE device path \\Device\\TitanHide",
            "github.com/mrexodia/TitanHide (TitanHide.cpp)", "upstream",
            75, "verified_source",
            "Specific default kernel device object string; may be customized if recompiled."
        },
        // Verified markers from HideYourVersion (C:\Users\bilgi\Desktop\a\av\driver\main.c)
        {
            "HYV-DRV-001", "HideYourVersion", "kernel_driver", "hex",
            "5C004400650076006900630065005C00570069006E0056006500720050006100740063006800",
            "UTF-16LE device path \\Device\\WinVerPatch",
            "C:\\Users\\bilgi\\Desktop\\a\\av\\driver\\main.c (line 22)", "1.2",
            70, "verified_source",
            "Specific to HideYourVersion OS build patcher driver."
        },
        {
            "HYV-DRV-002", "HideYourVersion", "kernel_driver", "hex",
            "76487956",
            "HYV_POOL_TAG 'VyHv' (little-endian 0x56794876)",
            "C:\\Users\\bilgi\\Desktop\\a\\av\\driver\\main.c (line 18)", "1.2",
            35, "verified_source",
            "4-byte pool tag; must be paired with \\Device\\WinVerPatch or OS version mismatch."
        }
    };
    return db;
}

Expected<BinarySignatureDatabase> BinarySignatureDatabase::loadFromJson(const Json& j) {
    if (!j.isObject()) return Expected<BinarySignatureDatabase>::Fail("Signature DB root must be a JSON object");
    if (!j.contains("db_version") || !j["db_version"].isNumber() || j["db_version"].asInt() != 1) {
        return Expected<BinarySignatureDatabase>::Fail("Invalid or unsupported signature db_version");
    }
    if (!j.contains("signatures") || !j["signatures"].isArray()) {
        return Expected<BinarySignatureDatabase>::Fail("Signature DB missing 'signatures' array");
    }

    BinarySignatureDatabase db;
    db.dbVersion_ = 1;
    std::set<std::string> seenIds;
    for (const auto& item : j["signatures"].asArray()) {
        auto parsed = BinarySignatureEntry::fromJsonStrict(item);
        if (!parsed) return Expected<BinarySignatureDatabase>::Fail(parsed.error);
        if (!seenIds.insert(parsed.value.signatureId).second) {
            return Expected<BinarySignatureDatabase>::Fail("Duplicate signature_id: " + parsed.value.signatureId);
        }
        db.entries_.push_back(std::move(parsed.value));
    }
    if (db.entries_.empty()) {
        return Expected<BinarySignatureDatabase>::Fail("Signature database contains zero entries");
    }
    return Expected<BinarySignatureDatabase>::Ok(std::move(db));
}

Expected<BinarySignatureDatabase> BinarySignatureDatabase::loadFromFile(const std::filesystem::path& path) {
    auto bytes = readFileBytes(path);
    if (!bytes) return Expected<BinarySignatureDatabase>::Fail("Cannot read signature DB: " + bytes.error);
    std::string text(bytes.value.begin(), bytes.value.end());
    auto parsed = Json::parse(text);
    if (!parsed) return Expected<BinarySignatureDatabase>::Fail("Signature DB JSON error: " + parsed.error);
    return loadFromJson(parsed.value);
}

Json BinarySignatureDatabase::toJson() const {
    Json j = Json::object();
    j["db_version"] = static_cast<int64_t>(dbVersion_);
    Json arr = Json::array();
    for (const auto& e : entries_) arr.push_back(e.toJson());
    j["signatures"] = std::move(arr);
    return j;
}

std::vector<const BinarySignatureEntry*> BinarySignatureDatabase::matchBytes(
    const uint8_t* data, size_t size, const std::string& binaryTypeFilter) const {
    std::vector<const BinarySignatureEntry*> matches;
    if (!data || size == 0) return matches;

    for (const auto& e : entries_) {
        if (!binaryTypeFilter.empty() && e.binaryType != binaryTypeFilter) continue;
        if (e.markerType == "ascii") {
            auto it = std::search(data, data + size, e.markerPattern.begin(), e.markerPattern.end());
            if (it != data + size) matches.push_back(&e);
        } else if (e.markerType == "hex") {
            auto pat = CryptoEngine::fromHex(e.markerPattern);
            if (pat && !pat.value.empty()) {
                auto it = std::search(data, data + size, pat.value.begin(), pat.value.end());
                if (it != data + size) matches.push_back(&e);
            }
        }
    }
    return matches;
}

} // namespace dp
