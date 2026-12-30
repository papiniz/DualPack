#include "protection/WebhookEngine.hpp"
#include "core/Paths.hpp"
#include "crypto/CryptoEngine.hpp"
#include "protection/PlaceholderEngine.hpp"

#include <Windows.h>
#include <dpapi.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <algorithm>
#include <cctype>
#include <cstring>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "winhttp.lib")

namespace dp {

namespace {

std::string toLowerCopy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string b64Encode(const uint8_t* data, size_t len) {
    if (!data || len == 0) return {};
    DWORD outLen = 0;
    if (!CryptBinaryToStringA(data, static_cast<DWORD>(len), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &outLen)) {
        return {};
    }
    std::string out(outLen, '\0');
    if (!CryptBinaryToStringA(data, static_cast<DWORD>(len), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out.data(), &outLen)) {
        return {};
    }
    if (!out.empty() && out.back() == '\0') out.pop_back();
    return out;
}

Expected<std::vector<uint8_t>> b64Decode(const std::string& b64) {
    if (b64.empty()) return Expected<std::vector<uint8_t>>::Fail("Empty base64 input");
    DWORD outLen = 0;
    if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()), CRYPT_STRING_BASE64, nullptr, &outLen, nullptr, nullptr)) {
        return Expected<std::vector<uint8_t>>::Fail("Invalid base64 encoding");
    }
    std::vector<uint8_t> out(outLen);
    if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()), CRYPT_STRING_BASE64, out.data(), &outLen, nullptr, nullptr)) {
        return Expected<std::vector<uint8_t>>::Fail("Base64 decode failed");
    }
    out.resize(outLen);
    return Expected<std::vector<uint8_t>>::Ok(std::move(out));
}

bool isPrivateOrLocalHost(const std::string& hostRaw) {
    std::string h = toLowerCopy(hostRaw);
    if (h.empty()) return true;
    if (h == "localhost" || h == "::1" || h == "[::1]" || h == "0.0.0.0" || h.ends_with(".local") || h.ends_with(".internal")) {
        return true;
    }
    // Parse IPv4 literal if present
    unsigned a = 0, b = 0, c = 0, d = 0;
    char extra = 0;
    if (std::sscanf(h.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) == 4 &&
        a <= 255 && b <= 255 && c <= 255 && d <= 255) {
        if (a == 127) return true;                          // Loopback 127.0.0.0/8
        if (a == 10) return true;                           // RFC1918 10.0.0.0/8
        if (a == 172 && b >= 16 && b <= 31) return true;    // RFC1918 172.16.0.0/12
        if (a == 192 && b == 168) return true;              // RFC1918 192.168.0.0/16
        if (a == 169 && b == 254) return true;              // Link-local 169.254.0.0/16
        if (a == 0) return true;                            // 0.0.0.0/8
    }
    return false;
}

bool vecContains(const std::vector<std::string>& v, const std::string& val) {
    return std::find(v.begin(), v.end(), val) != v.end();
}

} // namespace

Json WebhookDeliveryStatus::toJson() const {
    Json j = Json::object();
    j["endpointId"] = endpointId;
    j["displayName"] = displayName;
    j["eventType"] = eventType;
    j["success"] = success;
    j["httpStatus"] = static_cast<int64_t>(httpStatus);
    j["attempts"] = static_cast<int64_t>(attempts);
    j["timestamp"] = timestamp;
    j["detail"] = detail;
    return j;
}

Expected<std::string> WebhookSecurity::encryptUrlDpapi(const std::string& plainUrl) {
    if (plainUrl.empty()) return Expected<std::string>::Fail("Webhook URL cannot be empty");
    uint8_t entropy[16]{};
    if (!CryptoEngine::randomBytes(entropy, sizeof(entropy))) {
        return Expected<std::string>::Fail("Failed generating DPAPI entropy");
    }
    DATA_BLOB inBlob{static_cast<DWORD>(plainUrl.size()), reinterpret_cast<BYTE*>(const_cast<char*>(plainUrl.data()))};
    DATA_BLOB entBlob{sizeof(entropy), entropy};
    DATA_BLOB outBlob{};
    if (!CryptProtectData(&inBlob, L"DualPackWebhook", &entBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return Expected<std::string>::Fail("DPAPI CryptProtectData failed for webhook URL");
    }
    std::vector<uint8_t> packed(sizeof(entropy) + outBlob.cbData);
    std::memcpy(packed.data(), entropy, sizeof(entropy));
    std::memcpy(packed.data() + sizeof(entropy), outBlob.pbData, outBlob.cbData);
    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);

    std::string b64 = b64Encode(packed.data(), packed.size());
    SecureZeroMemory(packed.data(), packed.size());
    if (b64.empty()) return Expected<std::string>::Fail("Failed Base64 encoding encrypted webhook");
    return Expected<std::string>::Ok(std::move(b64));
}

Expected<SecureBuffer> WebhookSecurity::decryptUrlDpapi(const std::string& encryptedB64) {
    auto raw = b64Decode(encryptedB64);
    if (!raw || raw.value.size() <= 16) {
        return Expected<SecureBuffer>::Fail("Invalid encrypted webhook blob");
    }
    DATA_BLOB entBlob{16, raw.value.data()};
    DATA_BLOB inBlob{static_cast<DWORD>(raw.value.size() - 16), raw.value.data() + 16};
    DATA_BLOB outBlob{};
    if (!CryptUnprotectData(&inBlob, nullptr, &entBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return Expected<SecureBuffer>::Fail("DPAPI CryptUnprotectData failed for webhook URL");
    }
    SecureBuffer sb(outBlob.cbData);
    std::memcpy(sb.data(), outBlob.pbData, outBlob.cbData);
    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);
    return Expected<SecureBuffer>::Ok(std::move(sb));
}

Result WebhookSecurity::validateWebhookUrl(const std::string& url, bool blockPrivateNetworks) {
    if (url.empty() || url.size() > 2048) return Result::Fail("Webhook URL is empty or too long");
    std::wstring wUrl = utf8ToWide(url);
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t hostBuf[256]{};
    wchar_t pathBuf[1536]{};
    uc.lpszHostName = hostBuf;
    uc.dwHostNameLength = static_cast<DWORD>(std::size(hostBuf));
    uc.lpszUrlPath = pathBuf;
    uc.dwUrlPathLength = static_cast<DWORD>(std::size(pathBuf));

    if (!WinHttpCrackUrl(wUrl.c_str(), 0, 0, &uc)) {
        return Result::Fail("Malformed webhook URL");
    }
    if (blockPrivateNetworks && uc.nScheme != INTERNET_SCHEME_HTTPS) {
        return Result::Fail("Webhook endpoints must use HTTPS");
    }
    if (uc.nScheme != INTERNET_SCHEME_HTTPS && uc.nScheme != INTERNET_SCHEME_HTTP) {
        return Result::Fail("Unsupported URL scheme");
    }
    std::string host = wideToUtf8(hostBuf);
    if (host.empty()) return Result::Fail("Webhook URL missing hostname");
    if (blockPrivateNetworks && isPrivateOrLocalHost(host)) {
        return Result::Fail("SSRF protection blocked localhost/private/link-local webhook target");
    }
    return Result::Ok();
}

std::string WebhookSecurity::redactUrlForLogs(const std::string& url) {
    auto schemeEnd = url.find("://");
    if (schemeEnd == std::string::npos) return "[redacted-url]";
    auto pathStart = url.find('/', schemeEnd + 3);
    if (pathStart == std::string::npos) return url.substr(0, schemeEnd + 3) + "[redacted]";
    return url.substr(0, pathStart) + "/[redacted]";
}

Expected<std::string> WebhookFormatter::formatPayload(
    const WebhookEndpointConfig& ep,
    const ProtectionEvent& ev,
    const std::map<std::string, std::string>& context) {
    std::string tmpl = (ep.templateKind == "custom" && !ep.customTemplate.empty())
        ? ep.customTemplate
        : PlaceholderEngine::builtinTemplate(ep.templateKind);

    bool isRawJsonTemplate = (ep.provider == "generic" && ep.templateKind == "custom" &&
                              !tmpl.empty() && tmpl.front() == '{');
    auto renderedExp = PlaceholderEngine::render(
        tmpl,
        context,
        isRawJsonTemplate ? PlaceholderEscapeMode::JsonString : PlaceholderEscapeMode::None,
        true);
    if (!renderedExp) return renderedExp;
    const std::string& msg = renderedExp.value;

    if (isRawJsonTemplate) {
        auto checkJson = Json::parse(msg);
        if (!checkJson) return Expected<std::string>::Fail("Rendered custom JSON template is invalid JSON: " + checkJson.error);
        return Expected<std::string>::Ok(msg);
    }

    if (ep.provider == "discord") {
        Json embed = Json::object();
        embed["title"] = "DualPack · " + ev.eventType;
        embed["description"] = msg;
        embed["color"] = (ev.severity == "critical") ? 15158332 : (ev.severity == "warning" ? 15105570 : 5214199);
        embed["timestamp"] = ev.timestamp;
        Json embeds = Json::array();
        embeds.push_back(std::move(embed));
        Json root = Json::object();
        root["username"] = ep.displayName.empty() ? "DualPack Protection" : ep.displayName;
        root["embeds"] = std::move(embeds);
        return Expected<std::string>::Ok(root.dump());
    }

    if (ep.provider == "slack") {
        Json txt = Json::object();
        txt["type"] = "mrkdwn";
        txt["text"] = msg;
        Json sec = Json::object();
        sec["type"] = "section";
        sec["text"] = std::move(txt);
        Json blocks = Json::array();
        blocks.push_back(std::move(sec));
        Json root = Json::object();
        root["text"] = "DualPack · " + ev.eventType;
        root["blocks"] = std::move(blocks);
        return Expected<std::string>::Ok(root.dump());
    }

    if (ep.provider == "teams") {
        Json tb = Json::object();
        tb["type"] = "TextBlock";
        tb["text"] = msg;
        tb["wrap"] = true;
        Json body = Json::array();
        body.push_back(std::move(tb));
        Json card = Json::object();
        card["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json";
        card["type"] = "AdaptiveCard";
        card["version"] = "1.4";
        card["body"] = std::move(body);
        Json att = Json::object();
        att["contentType"] = "application/vnd.microsoft.card.adaptive";
        att["content"] = std::move(card);
        Json atts = Json::array();
        atts.push_back(std::move(att));
        Json root = Json::object();
        root["type"] = "message";
        root["attachments"] = std::move(atts);
        return Expected<std::string>::Ok(root.dump());
    }

    // Generic HTTP JSON
    Json root = Json::object();
    root["source"] = "DualPack";
    root["webhook"] = ep.displayName;
    root["event"] = ev.eventType;
    root["eventId"] = ev.eventId;
    root["severity"] = ev.severity;
    root["module"] = ev.module;
    root["timestamp"] = ev.timestamp;
    root["message"] = msg;
    return Expected<std::string>::Ok(root.dump());
}

bool WebhookDeliveryEngine::shouldDeliverForEndpoint(const WebhookEndpointConfig& ep, const ProtectionEvent& ev) {
    if (!ep.enabled || !ev.webhookEligible) return false;
    if (ev.eventType == "ManualTest") return true;

    const auto& modes = ep.deliveryModes;
    if (modes.empty() && ep.eventFilters.empty()) return true;

    bool modeMatch = false;
    if (vecContains(modes, "every_detection")) modeMatch = true;
    if (vecContains(modes, "startup") && (ev.eventType == "ApplicationStarted" || ev.eventType == "ApplicationReady")) modeMatch = true;
    if (vecContains(modes, "failure") && (ev.eventType == "ApplicationLaunchFailed" || ev.eventType == "ProtectionViolation" || ev.action == "blocked")) modeMatch = true;
    if (vecContains(modes, "critical_only") && ev.severity == "critical") modeMatch = true;
    if (vecContains(modes, "selected_events") && vecContains(ep.eventFilters, ev.eventType)) modeMatch = true;
    if (modes.empty() && !ep.eventFilters.empty() && vecContains(ep.eventFilters, ev.eventType)) modeMatch = true;
    return modeMatch;
}

void WebhookDeliveryEngine::configure(const WebhookCenterConfig& cfg, std::map<std::string, std::string> baseContext) {
    std::lock_guard<std::mutex> lk(mu_);
    cfg_ = cfg;
    baseContext_ = std::move(baseContext);
}

void WebhookDeliveryEngine::start() {
    stopping_.store(false);
    if (!worker_.joinable()) {
        worker_ = std::jthread([this](std::stop_token st) { workerLoop(st); });
    }
    if (busSubId_ == 0) {
        busSubId_ = ProtectionEventBus::instance().subscribe([this](const ProtectionEvent& ev) {
            enqueueEvent(ev);
        });
    }
}

void WebhookDeliveryEngine::flushAndStop(uint32_t timeoutMs) {
    if (busSubId_ != 0) {
        ProtectionEventBus::instance().unsubscribe(busSubId_);
        busSubId_ = 0;
    }
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    {
        std::unique_lock<std::mutex> lk(mu_);
        while (!queue_.empty() && std::chrono::steady_clock::now() < deadline) {
            lk.unlock();
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            lk.lock();
        }
    }
    stopping_.store(true);
    cv_.notify_all();
    if (worker_.joinable()) {
        worker_.request_stop();
        worker_.join();
    }
}

bool WebhookDeliveryEngine::checkRateLimitAndDedup(const WebhookEndpointConfig& ep, const ProtectionEvent& ev) {
    auto now = std::chrono::steady_clock::now();
    // Deduplication within cooldown window
    if (ep.cooldownMs > 0 && ev.eventType != "ManualTest") {
        std::string dedupKey = ep.id + "|" + ev.eventType + "|" + ev.module + "|" + ev.evidence;
        auto it = lastDedupTimes_.find(dedupKey);
        if (it != lastDedupTimes_.end()) {
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - it->second).count();
            if (elapsed < static_cast<long long>(ep.cooldownMs)) return false;
        }
        lastDedupTimes_[dedupKey] = now;
    }

    // Per-minute sliding rate limit
    auto& win = rateWindows_[ep.id];
    while (!win.empty() && std::chrono::duration_cast<std::chrono::seconds>(now - win.front()).count() >= 60) {
        win.pop_front();
    }
    if (win.size() >= std::max<uint32_t>(ep.rateLimitPerMin, 1u)) return false;
    win.push_back(now);
    return true;
}

bool WebhookDeliveryEngine::enqueueEvent(const ProtectionEvent& ev, const std::map<std::string, std::string>& extraCtx) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!cfg_.enabled || stopping_.load()) return false;
    bool queuedAny = false;
    for (const auto& ep : cfg_.endpoints) {
        if (!shouldDeliverForEndpoint(ep, ev)) continue;
        if (queue_.size() >= kMaxQueueSize) break;
        if (!checkRateLimitAndDedup(ep, ev)) continue;

        auto ctx = baseContext_;
        for (const auto& [k, v] : extraCtx) ctx[k] = v;
        ctx["event"] = ev.eventType;
        ctx["event_id"] = ev.eventId;
        ctx["module"] = ev.module;
        ctx["detection_category"] = ev.category;
        ctx["confidence"] = std::to_string(ev.confidence);
        ctx["policy"] = ev.policy;
        ctx["status"] = ev.action;
        ctx["webhook_name"] = ep.displayName;
        if (!ev.evidence.empty() && !ctx.count("detections")) ctx["detections"] = ev.evidence;

        queue_.push_back({ep, ev, std::move(ctx)});
        queuedAny = true;
    }
    if (queuedAny) cv_.notify_one();
    return queuedAny;
}

WebhookDeliveryStatus WebhookDeliveryEngine::deliverHttp(
    const WebhookEndpointConfig& ep, const std::string& body, const std::string& eventType) {
    WebhookDeliveryStatus st;
    st.endpointId = ep.id;
    st.displayName = ep.displayName;
    st.eventType = eventType;
    st.timestamp = currentUtcTimestampIso();

    // Decrypt URL just-in-time into SecureBuffer (never logged)
    SecureBuffer urlBuf;
    if (!ep.transientUrl.empty()) {
        urlBuf.assign(reinterpret_cast<const uint8_t*>(ep.transientUrl.data()), ep.transientUrl.size());
    } else if (!ep.encryptedUrlB64.empty()) {
        auto dec = WebhookSecurity::decryptUrlDpapi(ep.encryptedUrlB64);
        if (!dec) {
            st.detail = "Failed decrypting webhook URL: " + dec.error;
            return st;
        }
        urlBuf = std::move(dec.value);
    } else {
        st.detail = "Webhook endpoint has no configured URL";
        return st;
    }

    std::string plainUrl(reinterpret_cast<const char*>(urlBuf.data()), urlBuf.size());
    auto vr = WebhookSecurity::validateWebhookUrl(plainUrl, ep.blockPrivateNetworks);
    if (!vr) {
        SecureZeroMemory(plainUrl.data(), plainUrl.size());
        urlBuf.clear();
        st.detail = vr.message;
        return st;
    }

    std::wstring wUrl = utf8ToWide(plainUrl);
    SecureZeroMemory(plainUrl.data(), plainUrl.size());
    urlBuf.clear();

    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t hostBuf[256]{};
    wchar_t pathBuf[1536]{};
    uc.lpszHostName = hostBuf;
    uc.dwHostNameLength = static_cast<DWORD>(std::size(hostBuf));
    uc.lpszUrlPath = pathBuf;
    uc.dwUrlPathLength = static_cast<DWORD>(std::size(pathBuf));
    if (!WinHttpCrackUrl(wUrl.c_str(), 0, 0, &uc)) {
        SecureZeroMemory(wUrl.data(), wUrl.size() * sizeof(wchar_t));
        st.detail = "WinHttpCrackUrl failed";
        return st;
    }
    SecureZeroMemory(wUrl.data(), wUrl.size() * sizeof(wchar_t));

    uint32_t maxAttempts = std::min<uint32_t>(ep.maxRetries, 5u) + 1u;
    DWORD timeout = std::clamp<uint32_t>(ep.timeoutMs, 1000u, 30000u);

    for (uint32_t attempt = 1; attempt <= maxAttempts; ++attempt) {
        st.attempts = attempt;
        HINTERNET hSession = WinHttpOpen(L"DualPack-Webhook/2.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                         WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) {
            st.detail = "WinHttpOpen failed";
            continue;
        }
        WinHttpSetTimeouts(hSession, timeout, timeout, timeout, timeout);

        HINTERNET hConnect = WinHttpConnect(hSession, hostBuf, uc.nPort, 0);
        HINTERNET hRequest = hConnect ? WinHttpOpenRequest(
            hConnect, L"POST", pathBuf[0] ? pathBuf : L"/", nullptr,
            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
            (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0) : nullptr;

        bool sent = false;
        if (hRequest) {
            const wchar_t* hdrs = L"Content-Type: application/json\r\n";
            if (WinHttpSendRequest(hRequest, hdrs, static_cast<DWORD>(-1L),
                                   const_cast<char*>(body.data()), static_cast<DWORD>(body.size()),
                                   static_cast<DWORD>(body.size()), 0) &&
                WinHttpReceiveResponse(hRequest, nullptr)) {
                DWORD code = 0, cb = sizeof(code);
                if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                        WINHTTP_HEADER_NAME_BY_INDEX, &code, &cb, WINHTTP_NO_HEADER_INDEX)) {
                    st.httpStatus = code;
                    sent = (code >= 200 && code < 300);
                    st.detail = "HTTP " + std::to_string(code);
                }
            } else {
                st.detail = "WinHTTP transport error " + std::to_string(GetLastError());
            }
        }
        if (hRequest) WinHttpCloseHandle(hRequest);
        if (hConnect) WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);

        if (sent) {
            st.success = true;
            break;
        }
        if (attempt < maxAttempts) {
            uint32_t backoffMs = 200u * (1u << std::min<uint32_t>(attempt - 1, 4u));
            std::this_thread::sleep_for(std::chrono::milliseconds(backoffMs));
        }
    }

    SecureZeroMemory(hostBuf, sizeof(hostBuf));
    SecureZeroMemory(pathBuf, sizeof(pathBuf));
    return st;
}

WebhookDeliveryStatus WebhookDeliveryEngine::sendNow(
    const WebhookEndpointConfig& ep,
    const ProtectionEvent& ev,
    const std::map<std::string, std::string>& extraCtx) {
    auto ctx = PlaceholderEngine::buildDefaultContext();
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& [k, v] : baseContext_) ctx[k] = v;
    }
    for (const auto& [k, v] : extraCtx) ctx[k] = v;
    ctx["event"] = ev.eventType;
    ctx["event_id"] = ev.eventId;
    ctx["module"] = ev.module;
    ctx["status"] = ev.action;
    ctx["policy"] = ev.policy;
    ctx["webhook_name"] = ep.displayName;
    if (!ev.evidence.empty() && !ctx.count("detections")) ctx["detections"] = ev.evidence;

    auto bodyExp = WebhookFormatter::formatPayload(ep, ev, ctx);
    WebhookDeliveryStatus st;
    if (!bodyExp) {
        st.endpointId = ep.id;
        st.displayName = ep.displayName;
        st.eventType = ev.eventType;
        st.timestamp = currentUtcTimestampIso();
        st.detail = "Template render failed: " + bodyExp.error;
    } else {
        st = deliverHttp(ep, bodyExp.value, ev.eventType);
    }

    std::lock_guard<std::mutex> lk(mu_);
    history_.push_back(st);
    if (history_.size() > 100) history_.erase(history_.begin());
    return st;
}

void WebhookDeliveryEngine::workerLoop(std::stop_token st) {
    while (!st.stop_requested()) {
        QueuedItem item;
        {
            std::unique_lock<std::mutex> lk(mu_);
            cv_.wait_for(lk, std::chrono::milliseconds(200), [this, &st]() {
                return !queue_.empty() || stopping_.load() || st.stop_requested();
            });
            if (queue_.empty()) {
                if (stopping_.load() || st.stop_requested()) break;
                continue;
            }
            item = std::move(queue_.front());
            queue_.pop_front();
        }
        auto bodyExp = WebhookFormatter::formatPayload(item.endpoint, item.event, item.context);
        WebhookDeliveryStatus res;
        if (!bodyExp) {
            res.endpointId = item.endpoint.id;
            res.displayName = item.endpoint.displayName;
            res.eventType = item.event.eventType;
            res.timestamp = currentUtcTimestampIso();
            res.detail = "Template render failed: " + bodyExp.error;
        } else {
            res = deliverHttp(item.endpoint, bodyExp.value, item.event.eventType);
        }
        std::lock_guard<std::mutex> lk(mu_);
        history_.push_back(std::move(res));
        if (history_.size() > 100) history_.erase(history_.begin());
    }
}

std::vector<WebhookDeliveryStatus> WebhookDeliveryEngine::recentDeliveries(size_t maxCount) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (history_.size() <= maxCount) return history_;
    return std::vector<WebhookDeliveryStatus>(history_.end() - static_cast<ptrdiff_t>(maxCount), history_.end());
}

} // namespace dp
