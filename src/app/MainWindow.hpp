#pragma once

#include "app/BridgeController.hpp"
#include "app/WebViewHost.hpp"
#include "storage/HistoryStore.hpp"
#include <Windows.h>
#include <memory>

namespace dp {

class MainWindow {
public:
    MainWindow() = default;
    ~MainWindow();

    bool create(HINSTANCE hInst, int nCmdShow);
    int runMessageLoop();

private:
    static LRESULT CALLBACK wndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    LRESULT handleMessage(UINT msg, WPARAM wParam, LPARAM lParam);

    HWND hwnd_ = nullptr;
    HistoryStore history_;
    std::unique_ptr<WebViewHost> webview_;
    std::unique_ptr<BridgeController> bridge_;
};

} // namespace dp
