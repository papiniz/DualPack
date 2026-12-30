#include "app/WebViewHost.hpp"
#include "core/Paths.hpp"
#include "logging/Logger.hpp"

#include <WebView2EnvironmentOptions.h>

namespace dp {

WebViewHost::~WebViewHost() {
    if (webview_ && msgToken_.value != 0) {
        webview_->remove_WebMessageReceived(msgToken_);
    }
    if (controller_) {
        controller_->Close();
        controller_.Reset();
    }
    webview_.Reset();
    env_.Reset();
}

Result WebViewHost::init(
    HWND hwnd,
    const std::filesystem::path& uiFolder,
    const std::filesystem::path& userDataDir,
    MessageHandler onMessage) {
    hwnd_ = hwnd;
    messageHandler_ = std::move(onMessage);

    auto options = Microsoft::WRL::Make<CoreWebView2EnvironmentOptions>();
    HRESULT hr = CreateCoreWebView2EnvironmentWithOptions(
        nullptr,
        userDataDir.c_str(),
        options.Get(),
        Microsoft::WRL::Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler>(
            [this, uiFolder](HRESULT envHr, ICoreWebView2Environment* env) -> HRESULT {
                if (FAILED(envHr) || !env) {
                    Logger::instance().error("WebView2", "CreateCoreWebView2EnvironmentWithOptions failed: " + std::to_string(envHr));
                    return envHr;
                }
                env_ = env;
                return env_->CreateCoreWebView2Controller(
                    hwnd_,
                    Microsoft::WRL::Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler>(
                        [this, uiFolder](HRESULT ctrlHr, ICoreWebView2Controller* controller) -> HRESULT {
                            if (FAILED(ctrlHr) || !controller) {
                                Logger::instance().error("WebView2", "CreateCoreWebView2Controller failed: " + std::to_string(ctrlHr));
                                return ctrlHr;
                            }
                            controller_ = controller;
                            controller_->get_CoreWebView2(&webview_);

                            COREWEBVIEW2_COLOR bg{255, 20, 20, 21}; // #141415
                            Microsoft::WRL::ComPtr<ICoreWebView2Controller2> ctrl2;
                            if (SUCCEEDED(controller_.As(&ctrl2)) && ctrl2) {
                                ctrl2->put_DefaultBackgroundColor(bg);
                            }

                            RECT rc{};
                            GetClientRect(hwnd_, &rc);
                            controller_->put_Bounds(rc);

                            Microsoft::WRL::ComPtr<ICoreWebView2Settings> settings;
                            if (SUCCEEDED(webview_->get_Settings(&settings)) && settings) {
                                settings->put_IsScriptEnabled(TRUE);
                                settings->put_IsWebMessageEnabled(TRUE);
                                settings->put_AreDefaultContextMenusEnabled(FALSE);
                                settings->put_IsStatusBarEnabled(FALSE);
                                settings->put_IsZoomControlEnabled(FALSE);
                            }

                            Microsoft::WRL::ComPtr<ICoreWebView2_3> wv3;
                            if (SUCCEEDED(webview_.As(&wv3)) && wv3) {
                                wv3->SetVirtualHostNameToFolderMapping(
                                    L"dualpack.local",
                                    uiFolder.c_str(),
                                    COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND_ALLOW);
                            }

                            webview_->add_WebMessageReceived(
                                Microsoft::WRL::Callback<ICoreWebView2WebMessageReceivedEventHandler>(
                                    [this](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
                                        LPWSTR rawMsg = nullptr;
                                        if (FAILED(args->get_WebMessageAsJson(&rawMsg)) || !rawMsg) return S_OK;
                                        std::string msg = wideToUtf8(rawMsg);
                                        CoTaskMemFree(rawMsg);

                                        std::vector<std::wstring> droppedPaths;
                                        Microsoft::WRL::ComPtr<ICoreWebView2WebMessageReceivedEventArgs2> args2;
                                        if (SUCCEEDED(args->QueryInterface(IID_PPV_ARGS(&args2))) && args2) {
                                            Microsoft::WRL::ComPtr<ICoreWebView2ObjectCollectionView> objs;
                                            if (SUCCEEDED(args2->get_AdditionalObjects(&objs)) && objs) {
                                                UINT count = 0;
                                                objs->get_Count(&count);
                                                for (UINT i = 0; i < count; ++i) {
                                                    Microsoft::WRL::ComPtr<IUnknown> unk;
                                                    if (SUCCEEDED(objs->GetValueAtIndex(i, &unk)) && unk) {
                                                        Microsoft::WRL::ComPtr<ICoreWebView2File> fileObj;
                                                        if (SUCCEEDED(unk.As(&fileObj)) && fileObj) {
                                                            LPWSTR fPath = nullptr;
                                                            if (SUCCEEDED(fileObj->get_Path(&fPath)) && fPath) {
                                                                droppedPaths.emplace_back(fPath);
                                                                CoTaskMemFree(fPath);
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }

                                        if (messageHandler_) {
                                            messageHandler_(msg, droppedPaths);
                                        }
                                        return S_OK;
                                    }).Get(),
                                &msgToken_);

                            webview_->Navigate(L"https://dualpack.local/index.html");
                            return S_OK;
                        }).Get());
            }).Get());

    if (FAILED(hr)) {
        return Result::Fail("WebView2 initialization failed", static_cast<int>(hr));
    }
    return Result::Ok();
}

void WebViewHost::resize(RECT bounds) {
    if (controller_) {
        controller_->put_Bounds(bounds);
    }
}

void WebViewHost::postMessage(const std::string& jsonStr) {
    if (!webview_) return;
    std::wstring w = utf8ToWide(jsonStr);
    webview_->PostWebMessageAsJson(w.c_str());
}

} // namespace dp
