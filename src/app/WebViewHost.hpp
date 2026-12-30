#pragma once

#include "core/Result.hpp"
#include <Windows.h>
#include <ole2.h>
#include <unknwn.h>
#include <wrl.h>
#include <WebView2.h>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace dp {

class WebViewHost {
public:
    using MessageHandler = std::function<void(const std::string& jsonMessage, const std::vector<std::wstring>& droppedPaths)>;

    WebViewHost() = default;
    ~WebViewHost();

    Result init(
        HWND hwnd,
        const std::filesystem::path& uiFolder,
        const std::filesystem::path& userDataDir,
        MessageHandler onMessage);

    void resize(RECT bounds);
    void postMessage(const std::string& jsonStr);
    bool isReady() const noexcept { return webview_ != nullptr; }

private:
    HWND hwnd_ = nullptr;
    Microsoft::WRL::ComPtr<ICoreWebView2Environment> env_;
    Microsoft::WRL::ComPtr<ICoreWebView2Controller> controller_;
    Microsoft::WRL::ComPtr<ICoreWebView2> webview_;
    MessageHandler messageHandler_;
    EventRegistrationToken msgToken_{};
};

} // namespace dp
