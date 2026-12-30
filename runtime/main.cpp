#include "runtime/RuntimeEngine.hpp"
#include "core/Paths.hpp"
#include "pe/PeSectionBuilder.hpp"
#include "packaging/PackageFormat.hpp"

#include <Windows.h>
#include <shellapi.h>
#include <string>
#include <vector>

namespace {

// Lightweight Win32 passphrase prompt dialog built dynamically in memory (no extra .rc dialog template needed).
std::string promptPassphraseDialog() {
    // Simple PowerShell-free Win32 modal prompt via CreateWindowExW
    struct State {
        HWND hwnd = nullptr;
        HWND edit = nullptr;
        std::string result;
        bool submitted = false;
        bool done = false;
    } state;

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = [](HWND h, UINT m, WPARAM w, LPARAM l) -> LRESULT {
        auto* st = reinterpret_cast<State*>(GetWindowLongPtrW(h, GWLP_USERDATA));
        if (m == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(l);
            SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return TRUE;
        }
        if (m == WM_COMMAND && st) {
            if (LOWORD(w) == 1001) {
                wchar_t buf[256]{};
                GetWindowTextW(st->edit, buf, 256);
                st->result = dp::wideToUtf8(buf);
                SecureZeroMemory(buf, sizeof(buf));
                st->submitted = true;
                st->done = true;
                DestroyWindow(h);
                return 0;
            }
            if (LOWORD(w) == 1002) {
                st->done = true;
                DestroyWindow(h);
                return 0;
            }
        }
        if (m == WM_CLOSE && st) {
            st->done = true;
            DestroyWindow(h);
            return 0;
        }
        return DefWindowProcW(h, m, w, l);
    };
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = L"DualPackPassphraseDlg";
    RegisterClassExW(&wc);

    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);
    state.hwnd = CreateWindowExW(
        WS_EX_DLGMODALFRAME,
        wc.lpszClassName, L"DualPack — Enter Bundle Passphrase",
        WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        (sw - 380) / 2, (sh - 160) / 2, 380, 160,
        nullptr, nullptr, wc.hInstance, &state);

    CreateWindowExW(0, L"STATIC", L"Passphrase:", WS_CHILD | WS_VISIBLE, 16, 16, 330, 20, state.hwnd, nullptr, wc.hInstance, nullptr);
    state.edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_PASSWORD | ES_AUTOHSCROLL,
                                 16, 40, 330, 24, state.hwnd, nullptr, wc.hInstance, nullptr);
    CreateWindowExW(0, L"BUTTON", L"Unlock", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                    176, 78, 80, 28, state.hwnd, reinterpret_cast<HMENU>(1001), wc.hInstance, nullptr);
    CreateWindowExW(0, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE,
                    266, 78, 80, 28, state.hwnd, reinterpret_cast<HMENU>(1002), wc.hInstance, nullptr);
    SetFocus(state.edit);

    MSG msg{};
    while (!state.done && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN) {
            SendMessageW(state.hwnd, WM_COMMAND, 1001, 0);
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return state.submitted ? state.result : std::string{};
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    wchar_t exeBuf[MAX_PATH * 4]{};
    GetModuleFileNameW(nullptr, exeBuf, static_cast<DWORD>(std::size(exeBuf)));
    std::filesystem::path selfPath(exeBuf);

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool silentMode = false;
    bool diagnoseMode = false;
    std::string passphrase;

    if (argv) {
        for (int i = 1; i < argc; ++i) {
            std::wstring arg = argv[i];
            if (arg == L"--silent") silentMode = true;
            else if (arg == L"--diagnose") diagnoseMode = true;
            else if (arg.rfind(L"--passphrase=", 0) == 0) {
                passphrase = dp::wideToUtf8(arg.substr(13));
            }
        }
        LocalFree(argv);
    }

    // Check if passphrase mode is used and no CLI passphrase was passed
    if (passphrase.empty() && !silentMode) {
        auto secExp = dp::PeSectionBuilder::readCustomSection(selfPath, ".dpvm");
        if (secExp && secExp.value.size() >= 100) {
            uint32_t envSize = 0;
            std::memcpy(&envSize, secExp.value.data() + 80, 4);
            if (100 + envSize <= secExp.value.size() && envSize >= 8) {
                if (secExp.value[100 + 6] == static_cast<uint8_t>(dp::KeyProtectionMode::Passphrase)) {
                    passphrase = promptPassphraseDialog();
                    if (passphrase.empty()) return 1;
                }
            }
        }
    }

    if (diagnoseMode) {
        auto secExp = dp::PeSectionBuilder::readCustomSection(selfPath, ".dpvm");
        if (!secExp) return 2;
        dp::KeyManager km;
        auto pkgExp = dp::PackageFormat::parseAndVerifyContainer(std::move(secExp.value), km, passphrase);
        return pkgExp.ok ? 0 : 3;
    }

    auto rep = dp::RuntimeEngine::executeSelf(selfPath, passphrase, silentMode);
    SecureZeroMemory(passphrase.data(), passphrase.size());
    return rep.success ? 0 : 1;
}
