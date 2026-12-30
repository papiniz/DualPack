#include "storage/HistoryStore.hpp"
#include "core/Paths.hpp"

#include <algorithm>

namespace dp {

Json BuildHistoryRecord::toJson() const {
    Json j = Json::object();
    j["buildId"] = buildId;
    j["timestamp"] = timestamp;
    j["outputPath"] = outputPath;
    j["profileName"] = profileName;
    j["sourceTotalBytes"] = static_cast<int64_t>(sourceTotalBytes);
    j["finalExeBytes"] = static_cast<int64_t>(finalExeBytes);
    j["compressionRatio"] = compressionRatio;
    j["durationMs"] = durationMs;
    j["success"] = success;
    j["verified"] = verified;
    j["outputSha256"] = outputSha256;
    j["summary"] = summary;
    return j;
}

BuildHistoryRecord BuildHistoryRecord::fromJson(const Json& j) {
    BuildHistoryRecord r;
    if (!j.isObject()) return r;
    r.buildId = j["buildId"].asString();
    r.timestamp = j["timestamp"].asString();
    r.outputPath = j["outputPath"].asString();
    r.profileName = j["profileName"].asString();
    r.sourceTotalBytes = static_cast<uint64_t>(j["sourceTotalBytes"].asInt());
    r.finalExeBytes = static_cast<uint64_t>(j["finalExeBytes"].asInt());
    r.compressionRatio = j["compressionRatio"].asDouble(1.0);
    r.durationMs = j["durationMs"].asDouble(0.0);
    r.success = j["success"].asBool(false);
    r.verified = j["verified"].asBool(false);
    r.outputSha256 = j["outputSha256"].asString();
    r.summary = j["summary"].asString();
    return r;
}

void HistoryStore::init(const std::filesystem::path& appDataDir) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::error_code ec;
    std::filesystem::create_directories(appDataDir, ec);
    historyPath_ = appDataDir / L"history.json";
    settingsPath_ = appDataDir / L"settings.json";
    loadHistoryLocked();
}

void HistoryStore::loadHistoryLocked() {
    records_.clear();
    if (historyPath_.empty() || !std::filesystem::exists(historyPath_)) return;
    auto bytesExp = readFileBytes(historyPath_, 16 * 1024 * 1024);
    if (!bytesExp) return;
    std::string s(bytesExp.value.begin(), bytesExp.value.end());
    auto jExp = Json::parse(s);
    if (!jExp || !jExp.value.isArray()) return;
    for (const auto& item : jExp.value.asArray()) {
        records_.push_back(BuildHistoryRecord::fromJson(item));
    }
}

void HistoryStore::saveHistoryLocked() const {
    if (historyPath_.empty()) return;
    Json arr = Json::array();
    for (const auto& r : records_) arr.push_back(r.toJson());
    std::string s = arr.dump(2);
    writeFileBytes(historyPath_, reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

void HistoryStore::addRecord(const BuildHistoryRecord& rec) {
    std::lock_guard<std::mutex> lock(mutex_);
    records_.insert(records_.begin(), rec);
    if (records_.size() > 100) records_.resize(100);
    saveHistoryLocked();
}

std::vector<BuildHistoryRecord> HistoryStore::listRecords() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return records_;
}

void HistoryStore::clearRecords() {
    std::lock_guard<std::mutex> lock(mutex_);
    records_.clear();
    saveHistoryLocked();
}

Json HistoryStore::loadSettings() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (settingsPath_.empty() || !std::filesystem::exists(settingsPath_)) {
        return Json::object();
    }
    auto bytesExp = readFileBytes(settingsPath_, 4 * 1024 * 1024);
    if (!bytesExp) return Json::object();
    std::string s(bytesExp.value.begin(), bytesExp.value.end());
    auto jExp = Json::parse(s);
    return jExp ? jExp.value : Json::object();
}

Result HistoryStore::saveSettings(const Json& settings) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (settingsPath_.empty()) return Result::Fail("HistoryStore not initialized");
    std::string s = settings.dump(2);
    return writeFileBytes(settingsPath_, reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

} // namespace dp
