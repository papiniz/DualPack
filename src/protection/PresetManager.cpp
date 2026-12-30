#include "protection/PresetManager.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <ShlObj.h>
#include <algorithm>
#include <set>

namespace dp {

namespace {

std::filesystem::path defaultPresetDir() {
    PWSTR localApp = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localApp)) && localApp) {
        std::filesystem::path p = std::filesystem::path(localApp) / L"DualPack" / L"presets";
        CoTaskMemFree(localApp);
        return p;
    }
    return std::filesystem::temp_directory_path() / L"DualPack_presets";
}

std::string sanitizePresetFileStem(const std::string& name) {
    std::string out;
    for (unsigned char c : name) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-' || c == ' ') {
            out.push_back(static_cast<char>(c));
        }
    }
    if (out.empty()) out = "preset";
    return out;
}

void diffJsonRecursive(const std::string& prefix, const Json& a, const Json& b, std::vector<PresetDiffEntry>& out) {
    if (a.isObject() && b.isObject()) {
        std::set<std::string> keys;
        for (const auto& [k, _] : a.asObject()) keys.insert(k);
        for (const auto& [k, _] : b.asObject()) keys.insert(k);
        for (const auto& k : keys) {
            std::string sub = prefix.empty() ? k : (prefix + "." + k);
            if (!a.contains(k)) {
                out.push_back({sub, "<unset>", b[k].dump()});
            } else if (!b.contains(k)) {
                out.push_back({sub, a[k].dump(), "<unset>"});
            } else {
                diffJsonRecursive(sub, a[k], b[k], out);
            }
        }
        return;
    }
    std::string sa = a.dump();
    std::string sb = b.dump();
    if (sa != sb) {
        out.push_back({prefix, sa, sb});
    }
}

} // namespace

Json PresetDiffEntry::toJson() const {
    Json j = Json::object();
    j["fieldPath"] = fieldPath;
    j["leftValue"] = leftValue;
    j["rightValue"] = rightValue;
    return j;
}

Json ProtectionPreset::toJson(bool stripWebhookSecrets) const {
    Json j = Json::object();
    j["schema_version"] = static_cast<int64_t>(schemaVersion);
    j["name"] = name;
    j["description"] = description;
    j["created_at"] = createdAt;
    j["last_modified"] = lastModified;
    j["builtin"] = builtin;
    j["config"] = config.toJson(stripWebhookSecrets);
    return j;
}

Expected<ProtectionPreset> ProtectionPreset::fromJsonStrict(const Json& j) {
    if (!j.isObject()) return Expected<ProtectionPreset>::Fail("Preset JSON must be an object");
    static const std::set<std::string> kAllowed = {
        "schema_version", "name", "description", "created_at", "last_modified", "builtin", "config"
    };
    for (const auto& [k, _] : j.asObject()) {
        if (!kAllowed.count(k)) return Expected<ProtectionPreset>::Fail("Unknown preset field: " + k);
    }
    if (!j.contains("name") || !j["name"].isString() || j["name"].asString().empty()) {
        return Expected<ProtectionPreset>::Fail("Preset missing non-empty 'name'");
    }
    if (j.contains("schema_version") && (!j["schema_version"].isNumber() || j["schema_version"].asInt() != 1)) {
        return Expected<ProtectionPreset>::Fail("Unsupported preset schema_version");
    }
    if (!j.contains("config") || !j["config"].isObject()) {
        return Expected<ProtectionPreset>::Fail("Preset missing 'config' object");
    }
    auto cfgExp = ProtectionConfig::fromJsonStrict(j["config"]);
    if (!cfgExp) return Expected<ProtectionPreset>::Fail("Invalid preset config: " + cfgExp.error);

    ProtectionPreset p;
    p.name = j["name"].asString();
    p.description = j["description"].asString();
    p.createdAt = j["created_at"].asStringOr(currentUtcTimestampIso());
    p.lastModified = j["last_modified"].asStringOr(currentUtcTimestampIso());
    p.schemaVersion = 1;
    p.builtin = false; // Imported/saved presets are never marked built-in
    p.config = std::move(cfgExp.value);
    p.config.presetName = p.name;
    // Strip any webhook secrets during deserialization for safe portability
    for (auto& ep : p.config.webhooks.endpoints) {
        ep.encryptedUrlB64.clear();
        ep.transientUrl.clear();
    }
    return Expected<ProtectionPreset>::Ok(std::move(p));
}

PresetManager::PresetManager(std::filesystem::path storageDir)
    : storageDir_(storageDir.empty() ? defaultPresetDir() : std::move(storageDir)) {}

std::filesystem::path PresetManager::presetPathForName(const std::string& name) const {
    return storageDir_ / utf8ToWide(sanitizePresetFileStem(name) + ".dppreset.json");
}

std::vector<ProtectionPreset> PresetManager::builtinPresets() {
    std::vector<ProtectionPreset> out;
    const std::string ts = "2026-01-01T00:00:00Z";

    // 1. Development
    {
        ProtectionPreset p;
        p.name = "Development";
        p.description = "Audit-only diagnostics, debugger allowed, no blocking policies";
        p.createdAt = ts; p.lastModified = ts; p.builtin = true;
        p.config.presetName = p.name;
        p.config.antiDebugger.enabled = true;
        p.config.antiDebugger.policy = PolicyAction::Audit;
        p.config.antiDebugger.allowInDevEnv = true;
        p.config.integrity.enabled = true;
        p.config.integrity.policy = PolicyAction::Audit;
        out.push_back(std::move(p));
    }
    // 2. Standard Protection
    {
        ProtectionPreset p;
        p.name = "Standard Protection";
        p.description = "Balanced integrity verification, single instance per user, anti-spoof Win10 22H2+";
        p.createdAt = ts; p.lastModified = ts; p.builtin = true;
        p.config.presetName = p.name;
        p.config.integrity.enabled = true;
        p.config.integrity.policy = PolicyAction::Enforce;
        p.config.antiDumper.enabled = true;
        p.config.antiDumper.policy = PolicyAction::Warn;
        p.config.windowsCompatibility.enabled = true;
        p.config.windowsCompatibility.policy = PolicyAction::Enforce;
        p.config.windowsCompatibility.minVersionPreset = "win10_22h2";
        p.config.instanceControl.scope = "per_user";
        out.push_back(std::move(p));
    }
    // 3. Strict Integrity
    {
        ProtectionPreset p;
        p.name = "Strict Integrity";
        p.description = "Enforced memory integrity, SHA-256/384/512, periodic runtime monitoring, anti-debugger";
        p.createdAt = ts; p.lastModified = ts; p.builtin = true;
        p.config.presetName = p.name;
        p.config.integrity.enabled = true;
        p.config.integrity.policy = PolicyAction::Enforce;
        p.config.integrity.sha256 = true;
        p.config.integrity.sha384 = true;
        p.config.integrity.sha512 = true;
        p.config.integrity.runtimeMonitoring = true;
        p.config.integrity.verifyIntervalMs = 5000;
        p.config.antiDumper.enabled = true;
        p.config.antiDumper.policy = PolicyAction::Enforce;
        p.config.antiDebugger.enabled = true;
        p.config.antiDebugger.policy = PolicyAction::Enforce;
        p.config.antiDebugger.allowInDevEnv = false;
        out.push_back(std::move(p));
    }
    // 4. Enterprise Policy
    {
        ProtectionPreset p;
        p.name = "Enterprise Policy";
        p.description = "TPM 2.0 & Secure Boot required, HVCI optional, Win11 22H2+, anti-sandbox enforce";
        p.createdAt = ts; p.lastModified = ts; p.builtin = true;
        p.config.presetName = p.name;
        p.config.platformRequirements.tpm20 = {true, true};
        p.config.platformRequirements.secureBoot = {true, true};
        p.config.platformRequirements.hvci = {true, false};
        p.config.windowsCompatibility.enabled = true;
        p.config.windowsCompatibility.policy = PolicyAction::Enforce;
        p.config.windowsCompatibility.minVersionPreset = "win11_22h2";
        p.config.antiSandbox.enabled = true;
        p.config.antiSandbox.policy = PolicyAction::Enforce;
        p.config.antiSandbox.minConfidenceToBlock = 75;
        p.config.internetRequirement.enabled = true;
        p.config.internetRequirement.policy = PolicyAction::Enforce;
        out.push_back(std::move(p));
    }
    // 5. Compatibility First
    {
        ProtectionPreset p;
        p.name = "Compatibility First";
        p.description = "Broad Windows 10 1809+ compatibility, audit-only platform checks, unlimited instances";
        p.createdAt = ts; p.lastModified = ts; p.builtin = true;
        p.config.presetName = p.name;
        p.config.windowsCompatibility.enabled = true;
        p.config.windowsCompatibility.policy = PolicyAction::Warn;
        p.config.windowsCompatibility.minVersionPreset = "win10_1809";
        p.config.integrity.enabled = true;
        p.config.integrity.policy = PolicyAction::Audit;
        out.push_back(std::move(p));
    }
    return out;
}

std::vector<ProtectionPreset> PresetManager::listPresets() const {
    auto list = builtinPresets();
    std::error_code ec;
    if (!std::filesystem::exists(storageDir_, ec)) return list;
    for (const auto& entry : std::filesystem::directory_iterator(storageDir_, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        auto bytes = readFileBytes(entry.path());
        if (!bytes || bytes.value.size() > kMaxImportBytes) continue;
        std::string txt(bytes.value.begin(), bytes.value.end());
        auto parsed = Json::parse(txt);
        if (!parsed) continue;
        auto pr = ProtectionPreset::fromJsonStrict(parsed.value);
        if (pr) list.push_back(std::move(pr.value));
    }
    return list;
}

Expected<ProtectionPreset> PresetManager::getPreset(const std::string& name) const {
    for (const auto& p : listPresets()) {
        if (p.name == name) return Expected<ProtectionPreset>::Ok(p);
    }
    return Expected<ProtectionPreset>::Fail("Preset not found: " + name);
}

Result PresetManager::savePreset(const ProtectionPreset& preset) {
    if (preset.name.empty()) return Result::Fail("Preset name cannot be empty");
    for (const auto& b : builtinPresets()) {
        if (b.name == preset.name) return Result::Fail("Cannot overwrite built-in preset '" + preset.name + "'");
    }
    std::error_code ec;
    std::filesystem::create_directories(storageDir_, ec);
    ProtectionPreset copy = preset;
    copy.builtin = false;
    copy.schemaVersion = 1;
    if (copy.createdAt.empty()) copy.createdAt = currentUtcTimestampIso();
    copy.lastModified = currentUtcTimestampIso();
    copy.config.presetName = copy.name;

    std::string dump = copy.toJson(true).dump(true);
    return writeFileBytes(presetPathForName(copy.name), reinterpret_cast<const uint8_t*>(dump.data()), dump.size());
}

Result PresetManager::renamePreset(const std::string& oldName, const std::string& newName) {
    if (newName.empty()) return Result::Fail("New preset name cannot be empty");
    auto oldExp = getPreset(oldName);
    if (!oldExp) return Result::Fail(oldExp.error);
    if (oldExp.value.builtin) return Result::Fail("Cannot rename built-in preset");
    ProtectionPreset updated = oldExp.value;
    updated.name = newName;
    auto sr = savePreset(updated);
    if (!sr) return sr;
    std::error_code ec;
    std::filesystem::remove(presetPathForName(oldName), ec);
    return Result::Ok();
}

Result PresetManager::duplicatePreset(const std::string& sourceName, const std::string& newName) {
    auto src = getPreset(sourceName);
    if (!src) return Result::Fail(src.error);
    ProtectionPreset dup = src.value;
    dup.name = newName;
    dup.builtin = false;
    dup.createdAt = currentUtcTimestampIso();
    dup.lastModified = dup.createdAt;
    return savePreset(dup);
}

Result PresetManager::deletePreset(const std::string& name) {
    for (const auto& b : builtinPresets()) {
        if (b.name == name) return Result::Fail("Cannot delete built-in preset");
    }
    std::error_code ec;
    auto p = presetPathForName(name);
    if (!std::filesystem::exists(p, ec)) return Result::Fail("Preset not found: " + name);
    std::filesystem::remove(p, ec);
    return ec ? Result::Fail("Failed deleting preset file") : Result::Ok();
}

Result PresetManager::exportPresetToFile(const std::string& name, const std::filesystem::path& filePath) const {
    auto pExp = getPreset(name);
    if (!pExp) return Result::Fail(pExp.error);
    std::string dump = pExp.value.toJson(true).dump(true); // Always strips webhook secrets!
    return writeFileBytes(filePath, reinterpret_cast<const uint8_t*>(dump.data()), dump.size());
}

Expected<ProtectionPreset> PresetManager::importPresetFromFile(const std::filesystem::path& filePath, bool saveToStore) {
    std::error_code ec;
    if (!std::filesystem::exists(filePath, ec)) {
        return Expected<ProtectionPreset>::Fail("Import file not found");
    }
    auto sz = std::filesystem::file_size(filePath, ec);
    if (ec || sz == 0 || sz > kMaxImportBytes) {
        return Expected<ProtectionPreset>::Fail("Import preset exceeds 512 KiB limit or is empty");
    }
    auto bytes = readFileBytes(filePath);
    if (!bytes) return Expected<ProtectionPreset>::Fail(bytes.error);
    std::string text(bytes.value.begin(), bytes.value.end());
    auto jExp = Json::parse(text);
    if (!jExp) return Expected<ProtectionPreset>::Fail("Invalid preset JSON: " + jExp.error);
    auto pr = ProtectionPreset::fromJsonStrict(jExp.value);
    if (!pr) return pr;
    if (saveToStore) {
        auto sr = savePreset(pr.value);
        if (!sr) return Expected<ProtectionPreset>::Fail(sr.message);
    }
    return pr;
}

std::vector<PresetDiffEntry> PresetManager::compareConfigs(const ProtectionConfig& a, const ProtectionConfig& b) {
    std::vector<PresetDiffEntry> diffs;
    diffJsonRecursive("", a.toJson(true), b.toJson(true), diffs);
    return diffs;
}

void PresetManager::recordPreviousConfig(const ProtectionConfig& cfg) {
    previousConfig_ = cfg;
    hasPrevious_ = true;
}

Expected<ProtectionConfig> PresetManager::restorePreviousConfig() const {
    if (!hasPrevious_) return Expected<ProtectionConfig>::Fail("No previous configuration recorded");
    return Expected<ProtectionConfig>::Ok(previousConfig_);
}

} // namespace dp
