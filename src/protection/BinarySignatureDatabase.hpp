#pragma once

#include "core/Json.hpp"
#include "core/Result.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace dp {

struct BinarySignatureEntry {
    std::string signatureId;
    std::string productName;
    std::string binaryType;         // "kernel_driver", "dyndata", "pdb", "inf", "registry_service"
    std::string markerType;         // "ascii", "hex", "registry_value"
    std::string markerPattern;      // ASCII text or space-free hex bytes
    std::string expectedContext;    // e.g. "PE .rdata/.text or debug log string"
    std::string sourceProvenance;   // Exact file & version marker was verified from
    std::string version;
    uint32_t confidence = 50;       // 1..100
    std::string verificationStatus; // "verified_source", "verified_binary", "unverified"
    std::string falsePositiveNotes;

    Json toJson() const;
    static Expected<BinarySignatureEntry> fromJsonStrict(const Json& j);
};

class BinarySignatureDatabase {
public:
    static BinarySignatureDatabase loadBuiltinVerified();
    static Expected<BinarySignatureDatabase> loadFromJson(const Json& j);
    static Expected<BinarySignatureDatabase> loadFromFile(const std::filesystem::path& path);

    Json toJson() const;
    const std::vector<BinarySignatureEntry>& entries() const noexcept { return entries_; }

    // Matches byte buffer against all ascii/hex entries for a given binaryType (or empty = any).
    std::vector<const BinarySignatureEntry*> matchBytes(
        const uint8_t* data, size_t size, const std::string& binaryTypeFilter = "") const;

private:
    uint32_t dbVersion_ = 1;
    std::vector<BinarySignatureEntry> entries_;
};

} // namespace dp
