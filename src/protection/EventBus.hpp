#pragma once

#include "core/Json.hpp"
#include "protection/ProtectionTypes.hpp"

#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace dp {

struct ProtectionEvent {
    std::string eventId;
    std::string eventType;   // e.g. "ApplicationStarted", "ProtectionViolation", "IntegrityMismatch", ...
    std::string module;
    std::string category;
    std::string severity;    // "info", "warning", "critical"
    uint32_t confidence = 0;
    std::string timestamp;
    std::string evidence;
    std::string policy;
    std::string action;      // "allowed", "logged", "warned", "blocked", "terminated"
    bool webhookEligible = true;

    Json toJson() const;
};

class ProtectionEventBus {
public:
    using Subscriber = std::function<void(const ProtectionEvent&)>;

    static ProtectionEventBus& instance();

    uint64_t subscribe(Subscriber cb);
    void unsubscribe(uint64_t id);

    // Publishes an event to all subscribers and records it in the bounded ring history.
    ProtectionEvent publish(ProtectionEvent ev);

    std::vector<ProtectionEvent> recentEvents(size_t maxCount = 200) const;
    void clearHistory();

private:
    ProtectionEventBus() = default;
    mutable std::mutex mu_;
    std::atomic<uint64_t> seq_{0};
    std::vector<std::pair<uint64_t, Subscriber>> subs_;
    std::vector<ProtectionEvent> history_;
    static constexpr size_t kMaxHistory = 500;
};

} // namespace dp
