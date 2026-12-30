#pragma once

#include "bundler/BundlerEngine.hpp"
#include "core/Json.hpp"
#include "protection/PresetManager.hpp"
#include "protection/WebhookEngine.hpp"
#include "storage/HistoryStore.hpp"
#include <Windows.h>
#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace dp {

inline constexpr UINT WM_DP_BRIDGE_DISPATCH = WM_APP + 101;

class BridgeController {
public:
    using PostToUiFn = std::function<void(const std::string&)>;

    BridgeController(HWND hwnd, HistoryStore& historyStore, PostToUiFn postFn);
    ~BridgeController();

    void handleWebMessage(const std::string& rawJson, const std::vector<std::wstring>& droppedPaths);

    // Invoked on UI thread when worker thread posts a message back via PostMessageW.
    void drainUiQueue();

private:
    void postEventToUi(const std::string& eventName, const Json& payload);
    void sendResponse(const std::string& reqId, bool ok, const Json& data, const std::string& error = "");

    std::string openFileDialog(const std::string& filterType);
    std::string saveFileDialog(const std::string& defaultName, const std::string& filterType);
    BuildRequest parseBuildRequestParams(const Json& params);

    HWND hwnd_ = nullptr;
    HistoryStore& history_;
    PostToUiFn postFn_;

    std::mutex queueMu_;
    std::vector<std::string> uiQueue_;

    std::mutex buildMu_;
    std::jthread buildThread_;
    std::jthread monitorThread_;
    std::atomic<bool> cancelFlag_{false};
    std::atomic<bool> buildRunning_{false};
    std::atomic<bool> monitorRunning_{false};
    std::vector<uint8_t> cachedExtractedIconBytes_;
    PresetManager presetMgr_;
    WebhookDeliveryEngine uiWebhookEngine_;
};

} // namespace dp
