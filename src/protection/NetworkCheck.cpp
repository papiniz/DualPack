#include "protection/NetworkCheck.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <winhttp.h>

#pragma comment(lib, "winhttp.lib")

namespace dp {

InternetCheckSnapshot NetworkCheck::probeLive(const InternetRequirementConfig& cfg) {
    InternetCheckSnapshot snap;
    std::wstring wUrl = utf8ToWide(cfg.probeUrl.empty() ? "https://www.msftconnecttest.com/connecttest.txt" : cfg.probeUrl);

    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t hostBuf[256]{};
    wchar_t pathBuf[1024]{};
    uc.lpszHostName = hostBuf;
    uc.dwHostNameLength = static_cast<DWORD>(std::size(hostBuf));
    uc.lpszUrlPath = pathBuf;
    uc.dwUrlPathLength = static_cast<DWORD>(std::size(pathBuf));

    if (!WinHttpCrackUrl(wUrl.c_str(), 0, 0, &uc) || uc.nScheme != INTERNET_SCHEME_HTTPS) {
        snap.detail = "Probe URL must be a valid HTTPS URL";
        return snap;
    }

    HINTERNET hSession = WinHttpOpen(L"DualPack-ConnectivityCheck/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        snap.detail = "WinHttpOpen failed (" + std::to_string(GetLastError()) + ")";
        return snap;
    }

    DWORD timeout = std::clamp<uint32_t>(cfg.timeoutMs, 1000, 15000);
    WinHttpSetTimeouts(hSession, timeout, timeout, timeout, timeout);

    HINTERNET hConnect = WinHttpConnect(hSession, hostBuf, uc.nPort, 0);
    if (!hConnect) {
        snap.detail = "WinHttpConnect failed (" + std::to_string(GetLastError()) + ")";
        WinHttpCloseHandle(hSession);
        return snap;
    }

    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"HEAD", pathBuf[0] ? pathBuf : L"/",
                                            nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                            WINHTTP_FLAG_SECURE);
    if (!hRequest) {
        snap.detail = "WinHttpOpenRequest failed (" + std::to_string(GetLastError()) + ")";
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return snap;
    }

    if (WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD statusCode = 0;
        DWORD cb = sizeof(statusCode);
        if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &cb, WINHTTP_NO_HEADER_INDEX)) {
            snap.httpStatus = statusCode;
            snap.reachable = (statusCode >= 200 && statusCode < 400);
            snap.detail = "HTTPS probe returned HTTP " + std::to_string(statusCode);
        } else {
            snap.detail = "Connected but failed querying HTTP status";
        }
    } else {
        snap.detail = "No active internet connectivity (WinHTTP error " + std::to_string(GetLastError()) + ")";
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return snap;
}

ModuleAssessmentResult NetworkCheck::evaluate(const InternetRequirementConfig& cfg, const InternetCheckSnapshot& snap) {
    ModuleAssessmentResult res;
    res.module = "internet_requirement";
    res.enabled = cfg.enabled;
    res.policy = policyActionName(cfg.policy);

    if (!cfg.enabled) {
        res.summary = "Internet connectivity requirement disabled";
        return res;
    }

    AssessmentFinding f;
    f.id = "NET-001";
    f.module = res.module;
    f.name = "Active internet connectivity (HTTPS)";
    f.triggered = !snap.reachable;
    f.confidence = 100;
    f.severity = snap.reachable ? "info" : "definitive";
    f.evidence = "url=" + cfg.probeUrl + ", status=" + std::to_string(snap.httpStatus) + ", detail=" + snap.detail;
    f.explanation = snap.reachable
        ? "Internet connectivity verified via TLS HTTPS probe"
        : "Active internet connection is required but unreachable";
    res.findings.push_back(std::move(f));

    res.passed = snap.reachable;
    res.confidenceScore = snap.reachable ? 0 : 100;
    res.blocked = (!snap.reachable && cfg.policy == PolicyAction::Enforce);
    res.summary = snap.reachable
        ? ("Internet connectivity verified (HTTP " + std::to_string(snap.httpStatus) + ")")
        : ("Internet connection required (" + snap.detail + ")");
    return res;
}

} // namespace dp
