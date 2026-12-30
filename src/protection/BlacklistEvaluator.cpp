#include "protection/BlacklistEvaluator.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <TlHelp32.h>
#include <algorithm>
#include <cctype>
#include <filesystem>

namespace dp {

namespace {

std::string normStr(std::string s, bool caseSensitive) {
    if (caseSensitive) return s;
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::wstring expandEnvVarsW(const std::wstring& input) {
    DWORD needed = ExpandEnvironmentStringsW(input.c_str(), nullptr, 0);
    if (needed == 0) return input;
    std::wstring out(needed, L'\0');
    DWORD written = ExpandEnvironmentStringsW(input.c_str(), out.data(), needed);
    if (written == 0) return input;
    if (!out.empty() && out.back() == L'\0') out.pop_back();
    return out;
}

bool registryKeyExistsLive(const std::string& fullKey) {
    auto slash = fullKey.find('\\');
    if (slash == std::string::npos) return false;
    std::string hive = normStr(fullKey.substr(0, slash), false);
    std::wstring subKey = utf8ToWide(fullKey.substr(slash + 1));

    HKEY root = nullptr;
    if (hive == "hklm" || hive == "hkey_local_machine") root = HKEY_LOCAL_MACHINE;
    else if (hive == "hkcu" || hive == "hkey_current_user") root = HKEY_CURRENT_USER;
    else if (hive == "hkcr" || hive == "hkey_classes_root") root = HKEY_CLASSES_ROOT;
    else return false;

    HKEY hKey = nullptr;
    LONG st = RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hKey);
    if (st == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return true;
    }
    return false;
}

} // namespace

BlacklistSnapshot BlacklistEvaluator::collectLiveSnapshot() {
    BlacklistSnapshot snap;
    snap.useLiveOsLookups = true;

    wchar_t buf[256]{};
    DWORD len = static_cast<DWORD>(std::size(buf));
    if (GetUserNameW(buf, &len) && len > 0) snap.username = wideToUtf8(buf);

    len = static_cast<DWORD>(std::size(buf));
    if (GetComputerNameW(buf, &len) && len > 0) snap.computerName = wideToUtf8(buf);

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnap, &pe)) {
            do {
                snap.runningProcesses.insert(normStr(wideToUtf8(pe.szExeFile), false));
            } while (Process32NextW(hSnap, &pe));
        }
        CloseHandle(hSnap);
    }

    LPWCH envBlock = GetEnvironmentStringsW();
    if (envBlock) {
        for (const wchar_t* p = envBlock; *p != L'\0'; p += std::wcslen(p) + 1) {
            std::wstring entry(p);
            auto eq = entry.find(L'=');
            if (eq != std::wstring::npos && eq > 0) {
                snap.envVars[wideToUtf8(entry.substr(0, eq))] = wideToUtf8(entry.substr(eq + 1));
            }
        }
        FreeEnvironmentStringsW(envBlock);
    }
    return snap;
}

ModuleAssessmentResult BlacklistEvaluator::evaluate(const BlacklistConfig& cfg, const BlacklistSnapshot& snap) {
    ModuleAssessmentResult res;
    res.module = "blacklist";
    res.enabled = cfg.enabled;
    res.policy = policyActionName(cfg.policy);

    if (!cfg.enabled) {
        res.summary = "Custom environment blacklist disabled";
        return res;
    }

    size_t activeCategories = 0;
    size_t matchedCategories = 0;

    // 1. Blocked usernames
    if (!cfg.blockedUsernames.empty()) {
        ++activeCategories;
        std::string curUser = normStr(snap.username, cfg.caseSensitive);
        std::string matched;
        for (const auto& u : cfg.blockedUsernames) {
            if (curUser == normStr(u, cfg.caseSensitive)) {
                matched = u;
                break;
            }
        }
        AssessmentFinding f;
        f.id = "BL-USER";
        f.module = "blacklist";
        f.name = "Username blacklist rule";
        f.triggered = !matched.empty();
        f.confidence = f.triggered ? 100 : 0;
        f.severity = f.triggered ? "definitive" : "info";
        f.evidence = "currentUser=" + snap.username + (f.triggered ? (", matched=" + matched) : "");
        f.explanation = f.triggered ? "Current Windows username matches blacklist rule" : "Current username not blacklisted";
        if (f.triggered) ++matchedCategories;
        res.findings.push_back(std::move(f));
    }

    // 2. Blocked computer names
    if (!cfg.blockedComputerNames.empty()) {
        ++activeCategories;
        std::string curComp = normStr(snap.computerName, cfg.caseSensitive);
        std::string matched;
        for (const auto& c : cfg.blockedComputerNames) {
            if (curComp == normStr(c, cfg.caseSensitive)) {
                matched = c;
                break;
            }
        }
        AssessmentFinding f;
        f.id = "BL-HOST";
        f.module = "blacklist";
        f.name = "Computer name blacklist rule";
        f.triggered = !matched.empty();
        f.confidence = f.triggered ? 100 : 0;
        f.severity = f.triggered ? "definitive" : "info";
        f.evidence = "computerName=" + snap.computerName + (f.triggered ? (", matched=" + matched) : "");
        f.explanation = f.triggered ? "Host computer name matches blacklist rule" : "Computer name not blacklisted";
        if (f.triggered) ++matchedCategories;
        res.findings.push_back(std::move(f));
    }

    // 3. Blocked file or directory paths (supports %ENV% expansion)
    if (!cfg.blockedFilePaths.empty()) {
        ++activeCategories;
        std::string matched;
        for (const auto& rawPath : cfg.blockedFilePaths) {
            bool exists = false;
            if (snap.useLiveOsLookups) {
                std::wstring expanded = expandEnvVarsW(utf8ToWide(rawPath));
                std::error_code ec;
                exists = std::filesystem::exists(std::filesystem::path(expanded), ec);
            } else {
                std::string key = normStr(rawPath, cfg.caseSensitive);
                for (const auto& ep : snap.existingPaths) {
                    if (normStr(ep, cfg.caseSensitive) == key) { exists = true; break; }
                }
            }
            if (exists) {
                matched = rawPath;
                break;
            }
        }
        AssessmentFinding f;
        f.id = "BL-PATH";
        f.module = "blacklist";
        f.name = "File/directory path blacklist rule";
        f.triggered = !matched.empty();
        f.confidence = f.triggered ? 100 : 0;
        f.severity = f.triggered ? "definitive" : "info";
        f.evidence = f.triggered ? ("matchedPath=" + matched) : "no blacklisted path found";
        f.explanation = f.triggered ? "A blacklisted file or folder exists on this system" : "No blacklisted files/folders found";
        if (f.triggered) ++matchedCategories;
        res.findings.push_back(std::move(f));
    }

    // 4. Blocked running process names
    if (!cfg.blockedProcessNames.empty()) {
        ++activeCategories;
        std::string matched;
        for (const auto& p : cfg.blockedProcessNames) {
            if (snap.runningProcesses.count(normStr(p, false)) > 0) {
                matched = p;
                break;
            }
        }
        AssessmentFinding f;
        f.id = "BL-PROC";
        f.module = "blacklist";
        f.name = "Running process blacklist rule";
        f.triggered = !matched.empty();
        f.confidence = f.triggered ? 100 : 0;
        f.severity = f.triggered ? "definitive" : "info";
        f.evidence = f.triggered ? ("runningProcess=" + matched) : "no blacklisted process running";
        f.explanation = f.triggered ? "A blacklisted process is currently running" : "No blacklisted processes running";
        if (f.triggered) ++matchedCategories;
        res.findings.push_back(std::move(f));
    }

    // 5. Blocked registry keys
    if (!cfg.blockedRegistryKeys.empty()) {
        ++activeCategories;
        std::string matched;
        for (const auto& rk : cfg.blockedRegistryKeys) {
            bool exists = false;
            if (snap.useLiveOsLookups) {
                exists = registryKeyExistsLive(rk);
            } else {
                std::string key = normStr(rk, cfg.caseSensitive);
                for (const auto& ek : snap.existingRegistryKeys) {
                    if (normStr(ek, cfg.caseSensitive) == key) { exists = true; break; }
                }
            }
            if (exists) {
                matched = rk;
                break;
            }
        }
        AssessmentFinding f;
        f.id = "BL-REG";
        f.module = "blacklist";
        f.name = "Registry key blacklist rule";
        f.triggered = !matched.empty();
        f.confidence = f.triggered ? 100 : 0;
        f.severity = f.triggered ? "definitive" : "info";
        f.evidence = f.triggered ? ("matchedKey=" + matched) : "no blacklisted registry key present";
        f.explanation = f.triggered ? "A blacklisted Windows registry key exists" : "No blacklisted registry keys present";
        if (f.triggered) ++matchedCategories;
        res.findings.push_back(std::move(f));
    }

    // 6. Blocked environment variables (NAME or NAME=VALUE)
    if (!cfg.blockedEnvVars.empty()) {
        ++activeCategories;
        std::string matched;
        for (const auto& spec : cfg.blockedEnvVars) {
            auto eq = spec.find('=');
            std::string reqKey = (eq == std::string::npos) ? spec : spec.substr(0, eq);
            bool hasVal = (eq != std::string::npos);
            std::string reqVal = hasVal ? spec.substr(eq + 1) : "";
            for (const auto& [ek, ev] : snap.envVars) {
                if (normStr(ek, cfg.caseSensitive) == normStr(reqKey, cfg.caseSensitive)) {
                    if (!hasVal || normStr(ev, cfg.caseSensitive) == normStr(reqVal, cfg.caseSensitive)) {
                        matched = spec;
                        break;
                    }
                }
            }
            if (!matched.empty()) break;
        }
        AssessmentFinding f;
        f.id = "BL-ENV";
        f.module = "blacklist";
        f.name = "Environment variable blacklist rule";
        f.triggered = !matched.empty();
        f.confidence = f.triggered ? 100 : 0;
        f.severity = f.triggered ? "definitive" : "info";
        f.evidence = f.triggered ? ("matchedEnv=" + matched) : "no blacklisted env var present";
        f.explanation = f.triggered ? "A blacklisted environment variable matched" : "No blacklisted environment variables matched";
        if (f.triggered) ++matchedCategories;
        res.findings.push_back(std::move(f));
    }

    bool triggered = false;
    if (activeCategories > 0) {
        if (cfg.matchMode == "all") {
            triggered = (matchedCategories == activeCategories);
        } else {
            triggered = (matchedCategories > 0);
        }
    }

    res.confidenceScore = triggered ? 100 : (activeCategories > 0 ? static_cast<uint32_t>((matchedCategories * 100) / activeCategories) : 0);
    if (triggered) {
        res.passed = false;
        res.blocked = (cfg.policy == PolicyAction::Enforce);
        res.summary = "Blacklist rule matched (" + std::to_string(matchedCategories) + "/" +
                      std::to_string(activeCategories) + " categories, mode=" + cfg.matchMode + ")";
    } else {
        res.passed = true;
        res.summary = activeCategories == 0
            ? "Blacklist enabled with no active rules"
            : ("Blacklist passed (" + std::to_string(matchedCategories) + "/" +
               std::to_string(activeCategories) + " categories matched, mode=" + cfg.matchMode + ")");
    }
    return res;
}

} // namespace dp
