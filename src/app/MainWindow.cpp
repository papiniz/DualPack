#include "app/MainWindow.hpp"
#include "core/Paths.hpp"
#include "logging/Logger.hpp"

#include <dwmapi.h>

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif

namespace dp {

MainWindow::~MainWindow() {
    bridge_.reset();
    webview_.reset();
}

bool MainWindow::create(HINSTANCE hInst, int nCmdShow) {
    auto appData = getAppDataDirectory();
    Logger::instance().init(appData / L"logs");
    history_.init(appData);
    Logger::instance().info("App", "Starting DualPack desktop workbench");

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = &MainWindow::wndProc;
    wc.hInstance = hInst;
    wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(1));
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = CreateSolidBrush(RGB(20, 20, 21));
    wc.lpszClassName = L"DualPackMainWindowClass";
    RegisterClassExW(&wc);

    hwnd_ = CreateWindowExW(
        0,
        wc.lpszClassName,
        L"DualPack",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1360, 860,
        nullptr, nullptr, hInst, this);
    if (!hwnd_) return false;

    BOOL dark = TRUE;
    DwmSetWindowAttribute(hwnd_, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));

    webview_ = std::make_unique<WebViewHost>();
    bridge_ = std::make_unique<BridgeController>(
        hwnd_,
        history_,
        [this](const std::string& jsonMsg) {
            if (webview_) webview_->postMessage(jsonMsg);
        });

    auto uiDir = getExeDirectory() / L"ui";
    auto wvRes = webview_->init(
        hwnd_,
        uiDir,
        appData / L"webview2",
        [this](const std::string& jsonMsg, const std::vector<std::wstring>& dropped) {
            if (bridge_) bridge_->handleWebMessage(jsonMsg, dropped);
        });
    if (!wvRes) {
        MessageBoxW(hwnd_, utf8ToWide("WebView2 initialization failed: " + wvRes.message).c_str(),
                    L"DualPack", MB_OK | MB_ICONERROR);
    }

    ShowWindow(hwnd_, nCmdShow);
    UpdateWindow(hwnd_);
    return true;
}

int MainWindow::runMessageLoop() {
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}

LRESULT CALLBACK MainWindow::wndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    MainWindow* self = nullptr;
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        self = static_cast<MainWindow*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        self->hwnd_ = hwnd;
    } else {
        self = reinterpret_cast<MainWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }
    if (self) return self->handleMessage(msg, wParam, lParam);
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

LRESULT MainWindow::handleMessage(UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
            mmi->ptMinTrackSize.x = 1080;
            mmi->ptMinTrackSize.y = 680;
            return 0;
        }
        case WM_SIZE:
            if (webview_) {
                RECT rc{};
                GetClientRect(hwnd_, &rc);
                webview_->resize(rc);
            }
            return 0;
        case WM_DP_BRIDGE_DISPATCH:
            if (bridge_) bridge_->drainUiQueue();
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hwnd_, msg, wParam, lParam);
    }
}

} // namespace dp
