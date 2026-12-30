#include "core/Paths.hpp"

#include <Windows.h>
#include <ShlObj.h>
#include <algorithm>
#include <array>
#include <cwctype>

namespace dp {

std::wstring utf8ToWide(const std::string& utf8) {
    if (utf8.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), needed);
    return wide;
}

std::string wideToUtf8(const std::wstring& wide) {
    if (wide.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string utf8(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), utf8.data(), needed, nullptr, nullptr);
    return utf8;
}

static bool isReservedDosName(const std::wstring& stemUpper) {
    static constexpr std::array<const wchar_t*, 22> kReserved = {
        L"CON", L"PRN", L"AUX", L"NUL",
        L"COM1", L"COM2", L"COM3", L"COM4", L"COM5", L"COM6", L"COM7", L"COM8", L"COM9",
        L"LPT1", L"LPT2", L"LPT3", L"LPT4", L"LPT5", L"LPT6", L"LPT7", L"LPT8", L"LPT9"
    };
    for (const wchar_t* r : kReserved) {
        if (stemUpper == r) return true;
    }
    return false;
}

Expected<std::wstring> sanitizeFilename(const std::wstring& name) {
    if (name.empty()) {
        return Expected<std::wstring>::Fail("Filename cannot be empty");
    }
    if (name.find(L"..") != std::wstring::npos) {
        return Expected<std::wstring>::Fail("Path traversal token '..' rejected");
    }
    for (wchar_t ch : name) {
        if (ch < 0x20 || ch == L'<' || ch == L'>' || ch == L':' || ch == L'"' ||
            ch == L'/' || ch == L'\\' || ch == L'|' || ch == L'?' || ch == L'*') {
            return Expected<std::wstring>::Fail("Filename contains disallowed path or control characters");
        }
    }
    if (name == L"." || name == L".." || name.back() == L'.' || name.back() == L' ') {
        return Expected<std::wstring>::Fail("Invalid trailing dot/space in filename");
    }

    auto dotPos = name.find(L'.');
    std::wstring stem = (dotPos == std::wstring::npos) ? name : name.substr(0, dotPos);
    std::wstring stemUpper;
    stemUpper.reserve(stem.size());
    for (wchar_t ch : stem) stemUpper.push_back(static_cast<wchar_t>(std::towupper(ch)));
    if (isReservedDosName(stemUpper)) {
        return Expected<std::wstring>::Fail("Reserved Windows device name rejected");
    }
    return Expected<std::wstring>::Ok(name);
}

Expected<std::filesystem::path> resolveSafeChildPath(
    const std::filesystem::path& rootDir,
    const std::wstring& relativeName) {
    auto clean = sanitizeFilename(relativeName);
    if (!clean) return Expected<std::filesystem::path>::Fail(clean.error);

    std::error_code ec;
    auto base = std::filesystem::weakly_canonical(rootDir, ec);
    if (ec) base = rootDir.lexically_normal();

    auto candidate = (base / clean.value).lexically_normal();
    auto baseStr = base.wstring();
    auto candStr = candidate.wstring();
    if (!baseStr.empty() && baseStr.back() != L'\\' && baseStr.back() != L'/') {
        baseStr.push_back(L'\\');
    }
    if (candStr.size() <= baseStr.size() || _wcsnicmp(candStr.c_str(), baseStr.c_str(), baseStr.size()) != 0) {
        return Expected<std::filesystem::path>::Fail("Resolved path escapes target directory");
    }
    return Expected<std::filesystem::path>::Ok(candidate);
}

std::wstring deduplicateFilename(const std::wstring& preferred, const std::vector<std::wstring>& existing) {
    auto existsCaseInsensitive = [&](const std::wstring& candidate) {
        for (const auto& e : existing) {
            if (_wcsicmp(e.c_str(), candidate.c_str()) == 0) return true;
        }
        return false;
    };

    if (!existsCaseInsensitive(preferred)) return preferred;

    std::filesystem::path p(preferred);
    std::wstring stem = p.stem().wstring();
    std::wstring ext = p.extension().wstring();
    for (int i = 2; i < 1000; ++i) {
        std::wstring next = stem + L"_" + std::to_wstring(i) + ext;
        if (!existsCaseInsensitive(next)) return next;
    }
    return stem + L"_dup" + ext;
}

Expected<std::vector<uint8_t>> readFileBytes(const std::filesystem::path& path, uint64_t maxBytes) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return Expected<std::vector<uint8_t>>::Fail("Cannot open file for reading: " + wideToUtf8(path.wstring()));
    }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0) {
        CloseHandle(h);
        return Expected<std::vector<uint8_t>>::Fail("Cannot determine file size");
    }
    if (static_cast<uint64_t>(sz.QuadPart) > maxBytes) {
        CloseHandle(h);
        return Expected<std::vector<uint8_t>>::Fail("File exceeds maximum allowed size limit");
    }
    std::vector<uint8_t> out(static_cast<size_t>(sz.QuadPart));
    size_t offset = 0;
    while (offset < out.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(out.size() - offset, 4 * 1024 * 1024));
        DWORD readBytes = 0;
        if (!ReadFile(h, out.data() + offset, chunk, &readBytes, nullptr) || readBytes == 0) {
            CloseHandle(h);
            return Expected<std::vector<uint8_t>>::Fail("ReadFile failed");
        }
        offset += readBytes;
    }
    CloseHandle(h);
    return Expected<std::vector<uint8_t>>::Ok(std::move(out));
}

Result writeFileBytes(const std::filesystem::path& path, const uint8_t* data, size_t size) {
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
    }
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return Result::Fail("Cannot open file for writing: " + wideToUtf8(path.wstring()), static_cast<int>(GetLastError()));
    }
    size_t offset = 0;
    while (offset < size) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(size - offset, 4 * 1024 * 1024));
        DWORD written = 0;
        if (!WriteFile(h, data + offset, chunk, &written, nullptr) || written != chunk) {
            DWORD err = GetLastError();
            CloseHandle(h);
            return Result::Fail("WriteFile failed", static_cast<int>(err));
        }
        offset += written;
    }
    CloseHandle(h);
    return Result::Ok();
}

std::filesystem::path getExeDirectory() {
    wchar_t buf[MAX_PATH * 4]{};
    DWORD len = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf)));
    if (len == 0) return std::filesystem::current_path();
    return std::filesystem::path(buf).parent_path();
}

std::filesystem::path getAppDataDirectory() {
    PWSTR raw = nullptr;
    std::filesystem::path base;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &raw)) && raw) {
        base = std::filesystem::path(raw) / L"DualPack";
        CoTaskMemFree(raw);
    } else {
        base = getExeDirectory() / L"DualPackData";
    }
    std::error_code ec;
    std::filesystem::create_directories(base, ec);
    return base;
}

} // namespace dp
