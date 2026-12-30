#include "app/MainWindow.hpp"
#include <Windows.h>
#include <objbase.h>

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nCmdShow) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    dp::MainWindow win;
    if (!win.create(hInst, nCmdShow)) {
        CoUninitialize();
        return 1;
    }
    int rc = win.runMessageLoop();
    CoUninitialize();
    return rc;
}
