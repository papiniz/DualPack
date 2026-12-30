#pragma once

#include "core/Result.hpp"
#include "core/SecureBuffer.hpp"
#include "protection/EventBus.hpp"
#include "protection/ProtectionTypes.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace dp {

struct WebhookDeliveryStatus {
    std::string endpointId;
    std::string displayName;
    std::string eventType;
    bool success = false;
    uint32_t httpStatus = 0;
    uint32_t attempts = 0;
    std::string timestamp;
    std::string detail; // Never contains plaintext webhook URL!

    Json toJson() const;
};

class WebhookSecurity {
public:
    // Encrypts a webhook URL using Windows DPAPI (CurrentUser) + random entropy -> Base64 string.
    static Expected<std::string> encryptUrlDpapi(const std::string& plainUrl);
    // Decrypts a DPAPI Base64 blob into a SecureBuffer (auto-zeroed on release).
    static Expected<SecureBuffer> decryptUrlDpapi(const std::string& encryptedB64);

    // Validates URL scheme (HTTPS required when blockPrivateNetworks=true) and blocks SSRF targets
    // (localhost, 127.0.0.0/8, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16).
    static Result validateWebhookUrl(const std::string& url, bool blockPrivateNetworks = true);

    // Redacts sensitive URLs/tokens from diagnostic strings.
    static std::string redactUrlForLogs(const std::string& url);
};

class WebhookFormatter {
public:
    // Formats provider-specific JSON payload (Discord / Slack / Teams / Generic).
    static Expected<std::string> formatPayload(
        const WebhookEndpointConfig& ep,
        const ProtectionEvent& ev,
        const std::map<std::string, std::string>& context);
};

class WebhookDeliveryEngine {
public:
    static constexpr size_t kMaxQueueSize = 128;

    WebhookDeliveryEngine() = default;
    ~WebhookDeliveryEngine() { flushAndStop(3000); }
    WebhookDeliveryEngine(const WebhookDeliveryEngine&) = delete;
    WebhookDeliveryEngine& operator=(const WebhookDeliveryEngine&) = delete;

    void configure(const WebhookCenterConfig& cfg, std::map<std::string, std::string> baseContext = {});
    void start();
    void flushAndStop(uint32_t timeoutMs = 4000);

    // Enqueues an event (non-blocking; drops cleanly if queue full, deduplicated, or rate-limited).
    bool enqueueEvent(const ProtectionEvent& ev, const std::map<std::string, std::string>& extraCtx = {});

    // Synchronous single-shot send (used for ManualTest or launcher launch-failure reporting).
    WebhookDeliveryStatus sendNow(
        const WebhookEndpointConfig& ep,
        const ProtectionEvent& ev,
        const std::map<std::string, std::string>& extraCtx = {});

    std::vector<WebhookDeliveryStatus> recentDeliveries(size_t maxCount = 50) const;

    static bool shouldDeliverForEndpoint(const WebhookEndpointConfig& ep, const ProtectionEvent& ev);

private:
    struct QueuedItem {
        WebhookEndpointConfig endpoint;
        ProtectionEvent event;
        std::map<std::string, std::string> context;
    };

    void workerLoop(std::stop_token st);
    WebhookDeliveryStatus deliverHttp(const WebhookEndpointConfig& ep, const std::string& body, const std::string& eventType);
    bool checkRateLimitAndDedup(const WebhookEndpointConfig& ep, const ProtectionEvent& ev);

    mutable std::mutex mu_;
    std::condition_variable cv_;
    WebhookCenterConfig cfg_;
    std::map<std::string, std::string> baseContext_;
    std::deque<QueuedItem> queue_;
    std::vector<WebhookDeliveryStatus> history_;
    std::map<std::string, std::deque<std::chrono::steady_clock::time_point>> rateWindows_;
    std::map<std::string, std::chrono::steady_clock::time_point> lastDedupTimes_;
    std::jthread worker_;
    std::atomic<bool> stopping_{false};
    uint64_t busSubId_ = 0;
};

} // namespace dp
