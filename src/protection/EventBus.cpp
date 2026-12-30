#include "protection/EventBus.hpp"
#include "crypto/CryptoEngine.hpp"

namespace dp {

Json ProtectionEvent::toJson() const {
    Json j = Json::object();
    j["eventId"] = eventId;
    j["eventType"] = eventType;
    j["module"] = module;
    j["category"] = category;
    j["severity"] = severity;
    j["confidence"] = static_cast<int64_t>(confidence);
    j["timestamp"] = timestamp;
    j["evidence"] = evidence;
    j["policy"] = policy;
    j["action"] = action;
    j["webhookEligible"] = webhookEligible;
    return j;
}

ProtectionEventBus& ProtectionEventBus::instance() {
    static ProtectionEventBus bus;
    return bus;
}

uint64_t ProtectionEventBus::subscribe(Subscriber cb) {
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t id = ++seq_;
    subs_.emplace_back(id, std::move(cb));
    return id;
}

void ProtectionEventBus::unsubscribe(uint64_t id) {
    std::lock_guard<std::mutex> lk(mu_);
    std::erase_if(subs_, [id](const auto& p) { return p.first == id; });
}

ProtectionEvent ProtectionEventBus::publish(ProtectionEvent ev) {
    if (ev.eventId.empty()) {
        uint8_t rnd[6]{};
        CryptoEngine::randomBytes(rnd, sizeof(rnd));
        ev.eventId = "EVT-" + CryptoEngine::toHex(rnd, sizeof(rnd));
    }
    if (ev.timestamp.empty()) {
        ev.timestamp = currentUtcTimestampIso();
    }

    std::vector<Subscriber> snapshot;
    {
        std::lock_guard<std::mutex> lk(mu_);
        history_.push_back(ev);
        if (history_.size() > kMaxHistory) {
            history_.erase(history_.begin(), history_.begin() + static_cast<ptrdiff_t>(history_.size() - kMaxHistory));
        }
        snapshot.reserve(subs_.size());
        for (const auto& [_, fn] : subs_) snapshot.push_back(fn);
    }

    for (const auto& fn : snapshot) {
        if (fn) {
            try {
                fn(ev);
            } catch (...) {
                // Never allow a failing subscriber (e.g. UI or webhook) to crash the runtime
            }
        }
    }
    return ev;
}

std::vector<ProtectionEvent> ProtectionEventBus::recentEvents(size_t maxCount) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (history_.size() <= maxCount) return history_;
    return std::vector<ProtectionEvent>(history_.end() - static_cast<ptrdiff_t>(maxCount), history_.end());
}

void ProtectionEventBus::clearHistory() {
    std::lock_guard<std::mutex> lk(mu_);
    history_.clear();
}

} // namespace dp
