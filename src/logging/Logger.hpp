#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace dp {

enum class LogLevel {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3
};

struct LogEntry {
    std::string timestamp;
    LogLevel level = LogLevel::Info;
    std::string category;
    std::string message;
};

class Logger {
public:
    using SinkCallback = std::function<void(const LogEntry&)>;

    static Logger& instance();

    void init(const std::filesystem::path& logDir, size_t maxFileBytes = 2 * 1024 * 1024, int maxFiles = 5);
    void setMinLevel(LogLevel level);
    void setSink(SinkCallback cb);

    void log(LogLevel level, const std::string& category, const std::string& message);
    void debug(const std::string& category, const std::string& message);
    void info(const std::string& category, const std::string& message);
    void warn(const std::string& category, const std::string& message);
    void error(const std::string& category, const std::string& message);

    std::vector<LogEntry> recentEntries(size_t maxCount = 200) const;
    void clearRecent();
    std::filesystem::path currentLogPath() const;

private:
    Logger() = default;
    void rotateIfNeededLocked();

    mutable std::mutex mutex_;
    std::filesystem::path logDir_;
    std::filesystem::path currentFile_;
    size_t maxFileBytes_ = 2 * 1024 * 1024;
    int maxFiles_ = 5;
#ifdef NDEBUG
    LogLevel minLevel_ = LogLevel::Info;
#else
    LogLevel minLevel_ = LogLevel::Debug;
#endif
    std::vector<LogEntry> ring_;
    SinkCallback sink_;
};

const char* logLevelName(LogLevel lvl);

} // namespace dp
