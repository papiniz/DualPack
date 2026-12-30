#include "protection/PlaceholderEngine.hpp"
#include "core/Paths.hpp"
#include "protection/WindowsVersionEngine.hpp"

#include <Windows.h>
#include <cstdio>

namespace dp {

namespace {

std::string escapeJson(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string escapeMarkdown(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '*' || c == '_' || c == '`' || c == '~' || c == '|') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

bool isPlaceholderTokenSyntax(const std::string& s) {
    if (s.empty() || s.size() > 64) return false;
    auto isAlpha = [](unsigned char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; };
    if (!isAlpha(static_cast<unsigned char>(s[0]))) return false;
    for (unsigned char c : s) {
        if (!(isAlpha(c) || (c >= '0' && c <= '9') || c == ':')) return false;
    }
    return true;
}

} // namespace

const std::set<std::string>& PlaceholderEngine::supportedPlaceholders() {
    static const std::set<std::string> kAll = {
        "app_name", "app_version", "app_id",
        "user", "username", "computer", "hostname",
        "os", "os_version", "os_build", "architecture",
        "time", "date", "timezone", "timestamp", "uptime",
        "session_id", "instance_id", "instance_count",
        "status", "event", "event_id",
        "detections", "detection_count", "detection_category", "confidence",
        "integrity_status", "integrity_algorithm",
        "module", "module_version", "failure_reason",
        "policy", "preset",
        "hvci", "tpm", "secure_boot", "iommu", "vbs",
        "webhook_name", "elapsed_time", "build_id",
        "signature_status", "blacklist_match",
        "process_id", "process_name", "process_path", "process_architecture",
        "process_integrity", "process_protection_status", "process_detection",
        "process_creation_time", "process_parent", "process_session",
        "kernel_driver_status", "kernel_blocked_handles"
    };
    return kAll;
}

Result PlaceholderEngine::validateTemplate(const std::string& tmpl) {
    const auto& allowed = supportedPlaceholders();
    std::vector<std::string> unknown;
    for (size_t i = 0; i < tmpl.size(); ++i) {
        if (tmpl[i] == '{') {
            if (i + 1 < tmpl.size() && tmpl[i + 1] == '{') { ++i; continue; }
            size_t end = tmpl.find('}', i + 1);
            if (end == std::string::npos) continue;
            std::string name = tmpl.substr(i + 1, end - i - 1);
            if (!isPlaceholderTokenSyntax(name)) continue; // Literal JSON brace e.g. {"key": ...}
            auto colon = name.find(':');
            std::string baseName = (colon == std::string::npos) ? name : name.substr(0, colon);
            if (!allowed.count(baseName)) {
                unknown.push_back(baseName);
            }
            i = end;
        }
    }
    if (!unknown.empty()) {
        std::string msg = "Unknown placeholder(s): ";
        for (size_t k = 0; k < unknown.size(); ++k) {
            if (k > 0) msg += ", ";
            msg += "{" + unknown[k] + "}";
        }
        return Result::Fail(msg);
    }
    return Result::Ok();
}

std::map<std::string, std::string> PlaceholderEngine::buildDefaultContext() {
    std::map<std::string, std::string> m;

    wchar_t uBuf[256]{};
    DWORD uLen = static_cast<DWORD>(std::size(uBuf));
    std::string user = (GetUserNameW(uBuf, &uLen) && uLen > 0) ? wideToUtf8(uBuf) : "unknown";
    m["user"] = user;
    m["username"] = user;

    wchar_t cBuf[256]{};
    DWORD cLen = static_cast<DWORD>(std::size(cBuf));
    std::string comp = (GetComputerNameW(cBuf, &cLen) && cLen > 0) ? wideToUtf8(cBuf) : "unknown";
    m["computer"] = comp;
    m["hostname"] = comp;

    auto ws = WindowsVersionEngine::collectLiveSnapshot();
    std::string osName = (ws.rtlBuild >= 22000) ? "Windows 11" : "Windows 10";
    m["os"] = osName + " (Build " + std::to_string(ws.rtlBuild) + ")";
    m["os_version"] = std::to_string(ws.rtlMajor) + "." + std::to_string(ws.rtlMinor);
    m["os_build"] = std::to_string(ws.rtlBuild);
    m["architecture"] = ws.architecture;

    SYSTEMTIME lt{}, utc{};
    GetLocalTime(&lt);
    GetSystemTime(&utc);
    TIME_ZONE_INFORMATION tzi{};
    DWORD tzMode = GetTimeZoneInformation(&tzi);
    LONG biasMin = tzi.Bias + (tzMode == TIME_ZONE_ID_DAYLIGHT ? tzi.DaylightBias : tzi.StandardBias);
    LONG offsetMin = -biasMin;
    char sign = offsetMin >= 0 ? '+' : '-';
    int absOff = offsetMin >= 0 ? offsetMin : -offsetMin;

    char dateBuf[32], timeBuf[32], tzBuf[32], tsBuf[64];
    std::snprintf(dateBuf, sizeof(dateBuf), "%04u-%02u-%02u", lt.wYear, lt.wMonth, lt.wDay);
    std::snprintf(timeBuf, sizeof(timeBuf), "%02u:%02u:%02u", lt.wHour, lt.wMinute, lt.wSecond);
    std::snprintf(tzBuf, sizeof(tzBuf), "UTC%c%02d:%02d", sign, absOff / 60, absOff % 60);
    std::snprintf(tsBuf, sizeof(tsBuf), "%04u-%02u-%02uT%02u:%02u:%02u%c%02d:%02d",
                  lt.wYear, lt.wMonth, lt.wDay, lt.wHour, lt.wMinute, lt.wSecond, sign, absOff / 60, absOff % 60);
    m["date"] = dateBuf;
    m["time"] = timeBuf;
    m["timezone"] = tzBuf;
    m["timestamp"] = tsBuf;
    m["uptime"] = std::to_string(GetTickCount64() / 1000ULL) + "s";

    DWORD sid = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &sid);
    m["session_id"] = std::to_string(sid);
    m["process_id"] = std::to_string(GetCurrentProcessId());
    m["process_session"] = std::to_string(sid);
    m["process_architecture"] = ws.architecture;
    wchar_t modPath[MAX_PATH * 2]{};
    if (GetModuleFileNameW(nullptr, modPath, static_cast<DWORD>(std::size(modPath))) > 0) {
        std::filesystem::path mp(modPath);
        m["process_path"] = wideToUtf8(mp.wstring());
        m["process_name"] = wideToUtf8(mp.filename().wstring());
    }
    m["module_version"] = "2.0.0";
    return m;
}

Expected<std::string> PlaceholderEngine::render(
    const std::string& tmpl,
    const std::map<std::string, std::string>& values,
    PlaceholderEscapeMode escapeMode,
    bool strictValidation,
    const std::string& emptyFallback) {
    if (strictValidation) {
        auto vr = validateTemplate(tmpl);
        if (!vr) return Expected<std::string>::Fail(vr.message);
    }

    std::string out;
    out.reserve(tmpl.size() + 64);

    for (size_t i = 0; i < tmpl.size(); ++i) {
        if (tmpl[i] == '{') {
            if (i + 1 < tmpl.size() && tmpl[i + 1] == '{') {
                out.push_back('{');
                ++i;
                continue;
            }
            size_t end = tmpl.find('}', i + 1);
            if (end == std::string::npos) {
                out.push_back('{');
                continue;
            }
            std::string token = tmpl.substr(i + 1, end - i - 1);
            if (!isPlaceholderTokenSyntax(token)) {
                out.push_back('{');
                continue;
            }
            auto colon = token.find(':');
            std::string key = (colon == std::string::npos) ? token : token.substr(0, colon);

            auto it = values.find(key);
            std::string val = (it != values.end() && !it->second.empty()) ? it->second : emptyFallback;
            if (escapeMode == PlaceholderEscapeMode::JsonString) val = escapeJson(val);
            else if (escapeMode == PlaceholderEscapeMode::Markdown) val = escapeMarkdown(val);
            out += val;
            i = end;
        } else if (tmpl[i] == '}' && i + 1 < tmpl.size() && tmpl[i + 1] == '}') {
            out.push_back('}');
            ++i;
        } else {
            out.push_back(tmpl[i]);
        }
    }
    return Expected<std::string>::Ok(std::move(out));
}

std::string PlaceholderEngine::builtinTemplate(const std::string& kind) {
    if (kind == "integrity_violation") {
        return "DualPack Security Event\n"
               "Application: {app_name}\n"
               "Detection: {detections}\n"
               "Integrity: {integrity_status} ({integrity_algorithm})\n"
               "Module: {module}\n"
               "Time: {timestamp}\n"
               "Policy: {policy}";
    }
    if (kind == "launch_failed") {
        return "DualPack Launch Report\n"
               "Application: {app_name}\n"
               "User: {user}@{computer}\n"
               "OS: {os}\n"
               "Failure: {failure_reason}\n"
               "Detection: {detections}\n"
               "Time: {timestamp}";
    }
    return "DualPack Protection\n"
           "Application: {app_name} ({app_version})\n"
           "User: {user}@{computer}\n"
           "Operating System: {os}\n"
           "Time: {timestamp}\n"
           "Status: {status}";
}

bool isPlaceholderTokenSyntax(const std::string& s) {
    if (s.empty() || s.size() > 64) return false;
    auto isAlpha = [](unsigned char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; };
    if (!isAlpha(static_cast<unsigned char>(s[0]))) return false;
    for (unsigned char c : s) {
        if (!(isAlpha(c) || (c >= '0' && c <= '9') || c == ':')) return false;
    }
    return true;
}

} // namespace dp
