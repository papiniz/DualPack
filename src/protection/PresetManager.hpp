#pragma once

#include "core/Json.hpp"
#include "core/Result.hpp"
#include "protection/ProtectionTypes.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace dp {

struct ProtectionPreset {
    std::string name;
    std::string description;
    std::string createdAt;
    std::string lastModified;
    uint32_t schemaVersion = 1;
    bool builtin = false;
    ProtectionConfig config;

    Json toJson(bool stripWebhookSecrets = true) const;
    static Expected<ProtectionPreset> fromJsonStrict(const Json& j);
};

struct PresetDiffEntry {
    std::string fieldPath;
    std::string leftValue;
    std::string rightValue;
    Json toJson() const;
};

class PresetManager {
public:
    static constexpr size_t kMaxImportBytes = 512 * 1024; // 512 KiB strict import limit

    explicit PresetManager(std::filesystem::path storageDir = {});

    std::vector<ProtectionPreset> listPresets() const;
    Expected<ProtectionPreset> getPreset(const std::string& name) const;
    Result savePreset(const ProtectionPreset& preset);
    Result renamePreset(const std::string& oldName, const std::string& newName);
    Result duplicatePreset(const std::string& sourceName, const std::string& newName);
    Result deletePreset(const std::string& name);

    // Export strips all encrypted/plaintext webhook URLs so secrets never leave the machine.
    Result exportPresetToFile(const std::string& name, const std::filesystem::path& filePath) const;
    // Import enforces size limit, strict JSON schema, and strips any foreign webhook secrets.
    Expected<ProtectionPreset> importPresetFromFile(const std::filesystem::path& filePath, bool saveToStore = true);

    static std::vector<PresetDiffEntry> compareConfigs(const ProtectionConfig& a, const ProtectionConfig& b);
    static std::vector<ProtectionPreset> builtinPresets();

    void recordPreviousConfig(const ProtectionConfig& cfg);
    Expected<ProtectionConfig> restorePreviousConfig() const;

private:
    std::filesystem::path storageDir_;
    std::filesystem::path presetPathForName(const std::string& name) const;
    bool hasPrevious_ = false;
    ProtectionConfig previousConfig_;
};

} // namespace dp
