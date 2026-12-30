#include <Windows.h>
#include <cstdio>

extern "C" __declspec(dllexport) int __stdcall DualPackPluginMain(const wchar_t* arg) {
    if (arg && arg[0] != L'\0') {
        FILE* f = _wfopen(arg, L"wb");
        if (f) {
            std::fputs("PLUGIN_DLL_OK", f);
            std::fclose(f);
        }
    }
    return 42;
}

BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID) {
    return TRUE;
}
