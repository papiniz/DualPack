#include <Windows.h>
#include <cstdio>
#include <string>

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        const std::string prefix = "--marker=";
        if (arg.rfind(prefix, 0) == 0) {
            std::string path = arg.substr(prefix.size());
            FILE* f = std::fopen(path.c_str(), "wb");
            if (f) {
                std::fputs("PAYLOAD_B_OK", f);
                std::fclose(f);
            }
        }
    }
    return 0;
}
