#pragma once

#include "core/Json.hpp"
#include "core/Result.hpp"
#include <filesystem>
#include <mutex>
#include <string>
#include <vector>

namespace dp {

struct BuildHistoryRecord {
    std::string buildId;
    std::string timestamp;
    std::string outputPath;
    std::string profileName;
    uint64_t sourceTotalBytes = 0;
    uint64_t finalExeBytes = 0;
    double compressionRatio = 1.0;
    double durationMs = 0.0;
    bool success = false;
    bool verified = false;
    std::string outputSha256;
    std::string summary;

    Json toJson() const;
    static BuildHistoryRecord fromJson(const Json& j);
};

class HistoryStore {
public:
    void init(const std::filesystem::path& appDataDir);

    void addRecord(const BuildHistoryRecord& rec);
    std::vector<BuildHistoryRecord> listRecords() const;
    void clearRecords();

    Json loadSettings() const;
    Result saveSettings(const Json& settings);

private:
    void loadHistoryLocked();
    void saveHistoryLocked() const;

    mutable std::mutex mutex_;
    std::filesystem::path historyPath_;
    std::filesystem::path settingsPath_;
    std::vector<BuildHistoryRecord> records_;
};

} // namespace dp
