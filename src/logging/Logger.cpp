#include "logging/Logger.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <cstdio>
#include <fstream>

namespace dp {

const char* logLevelName(LogLevel lvl) {
    switch (lvl) {
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info: return "INFO";
        case LogLevel::Warn: return "WARN";
        case LogLevel::Error: return "ERROR";
    }
    return "INFO";
}

Logger& Logger::instance() {
    static Logger inst;
    return inst;
}

void Logger::init(const std::filesystem::path& logDir, size_t maxFileBytes, int maxFiles) {
    std::lock_guard<std::mutex> lock(mutex_);
    logDir_ = logDir;
    maxFileBytes_ = maxFileBytes;
    maxFiles_ = maxFiles;
    std::error_code ec;
    std::filesystem::create_directories(logDir_, ec);
    currentFile_ = logDir_ / L"dualpack.log";
}

void Logger::setMinLevel(LogLevel level) {
    std::lock_guard<std::mutex> lock(mutex_);
    minLevel_ = level;
}

void Logger::setSink(SinkCallback cb) {
    std::lock_guard<std::mutex> lock(mutex_);
    sink_ = std::move(cb);
}

static std::string currentIsoTimestamp() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u.%03u",
                  st.wYear, st.wMonth, st.wDay,
                  st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    return buf;
}

void Logger::rotateIfNeededLocked() {
    if (currentFile_.empty()) return;
    std::error_code ec;
    if (!std::filesystem::exists(currentFile_, ec)) return;
    auto sz = std::filesystem::file_size(currentFile_, ec);
    if (ec || sz < maxFileBytes_) return;

    for (int i = maxFiles_ - 1; i >= 1; --i) {
        auto src = logDir_ / (L"dualpack." + std::to_wstring(i) + L".log");
        auto dst = logDir_ / (L"dualpack." + std::to_wstring(i + 1) + L".log");
        if (std::filesystem::exists(dst, ec)) std::filesystem::remove(dst, ec);
        if (std::filesystem::exists(src, ec)) std::filesystem::rename(src, dst, ec);
    }
    auto firstBackup = logDir_ / L"dualpack.1.log";
    if (std::filesystem::exists(firstBackup, ec)) std::filesystem::remove(firstBackup, ec);
    std::filesystem::rename(currentFile_, firstBackup, ec);
}

void Logger::log(LogLevel level, const std::string& category, const std::string& message) {
    SinkCallback cbCopy;
    LogEntry entry{currentIsoTimestamp(), level, category, message};
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (static_cast<int>(level) < static_cast<int>(minLevel_)) return;

        ring_.push_back(entry);
        if (ring_.size() > 500) {
            ring_.erase(ring_.begin(), ring_.begin() + static_cast<ptrdiff_t>(ring_.size() - 500));
        }

        if (!currentFile_.empty()) {
            rotateIfNeededLocked();
            std::ofstream ofs(currentFile_, std::ios::app | std::ios::binary);
            if (ofs) {
                ofs << "[" << entry.timestamp << "] [" << logLevelName(level) << "] [" << category << "] " << message << "\r\n";
            }
        }
        cbCopy = sink_;
    }
    if (cbCopy) {
        cbCopy(entry);
    }
}

void Logger::debug(const std::string& category, const std::string& message) {
    log(LogLevel::Debug, category, message);
}

void Logger::info(const std::string& category, const std::string& message) {
    log(LogLevel::Info, category, message);
}

void Logger::warn(const std::string& category, const std::string& message) {
    log(LogLevel::Warn, category, message);
}

void Logger::error(const std::string& category, const std::string& message) {
    log(LogLevel::Error, category, message);
}

std::vector<LogEntry> Logger::recentEntries(size_t maxCount) const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (ring_.size() <= maxCount) return ring_;
    return std::vector<LogEntry>(ring_.end() - static_cast<ptrdiff_t>(maxCount), ring_.end());
}

void Logger::clearRecent() {
    std::lock_guard<std::mutex> lock(mutex_);
    ring_.clear();
}

std::filesystem::path Logger::currentLogPath() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return currentFile_;
}

} // namespace dp
