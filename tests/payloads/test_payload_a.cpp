#include <Windows.h>
#include <cstdio>
#include <string>

int main(int argc, char** argv) {
    // Benign test executable: writes a marker file when passed --marker=<path>
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        const std::string prefix = "--marker=";
        if (arg.rfind(prefix, 0) == 0) {
            std::string path = arg.substr(prefix.size());
            FILE* f = std::fopen(path.c_str(), "wb");
            if (f) {
                std::fputs("PAYLOAD_A_OK", f);
                std::fclose(f);
            }
        }
        const std::string inspectPrefix = "--inspect=";
        if (arg.rfind(inspectPrefix, 0) == 0) {
            wchar_t exeBuf[MAX_PATH * 2]{};
            GetModuleFileNameW(nullptr, exeBuf, static_cast<DWORD>(std::size(exeBuf)));
            std::wstring exePath(exeBuf);
            DWORD fileAttrs = GetFileAttributesW(exePath.c_str());
            size_t slash = exePath.find_last_of(L"\\/");
            std::wstring parentDir = (slash != std::wstring::npos) ? exePath.substr(0, slash) : L"";
            DWORD parentAttrs = parentDir.empty() ? INVALID_FILE_ATTRIBUTES : GetFileAttributesW(parentDir.c_str());

            std::string outPath = arg.substr(inspectPrefix.size());
            FILE* f = std::fopen(outPath.c_str(), "wb");
            if (f) {
                int needed = WideCharToMultiByte(CP_UTF8, 0, exePath.c_str(), -1, nullptr, 0, nullptr, nullptr);
                std::string utf8Self(needed > 1 ? needed - 1 : 0, '\0');
                if (needed > 1) WideCharToMultiByte(CP_UTF8, 0, exePath.c_str(), -1, utf8Self.data(), needed, nullptr, nullptr);
                std::fprintf(f, "%s|%lu|%lu", utf8Self.c_str(), static_cast<unsigned long>(fileAttrs), static_cast<unsigned long>(parentAttrs));
                std::fclose(f);
            }
        }
    }
    return 0;
}
