#include "app/BridgeController.hpp"
#include "core/Paths.hpp"
#include "logging/Logger.hpp"
#include "metadata/IconEditor.hpp"
#include "metadata/MetadataEditor.hpp"
#include "pe/PeAnalyzer.hpp"
#include "protection/BinarySignatureDatabase.hpp"
#include "protection/EventBus.hpp"
#include "protection/KernelDriverClient.hpp"
#include "protection/PlaceholderEngine.hpp"
#include "protection/PlatformSecurity.hpp"
#include "protection/ProcessIntegrityMonitor.hpp"
#include "protection/ProcessProtection.hpp"
#include "protection/ProtectionOrchestrator.hpp"
#include "protection/WindowsVersionEngine.hpp"
#include "runtime/RuntimeEngine.hpp"
#include "security/CompatibilityEngine.hpp"
#include "security/IntegrityVerifier.hpp"

#include <ShObjIdl.h>
#include <shellapi.h>
#include <wrl/client.h>

namespace dp {

BridgeController::BridgeController(HWND hwnd, HistoryStore& historyStore, PostToUiFn postFn)
    : hwnd_(hwnd), history_(historyStore), postFn_(std::move(postFn)) {
    Logger::instance().setSink([this](const LogEntry& entry) {
        Json p = Json::object();
        p["timestamp"] = entry.timestamp;
        p["level"] = logLevelName(entry.level);
        p["category"] = entry.category;
        p["message"] = entry.message;
        postEventToUi("logEntry", p);
    });
}

BridgeController::~BridgeController() {
    cancelFlag_.store(true);
    Logger::instance().setSink(nullptr);
    if (buildThread_.joinable()) {
        buildThread_.join();
    }
    if (monitorThread_.joinable()) {
        monitorThread_.join();
    }
}

void BridgeController::postEventToUi(const std::string& eventName, const Json& payload) {
    Json msg = Json::object();
    msg["type"] = "event";
    msg["event"] = eventName;
    msg["data"] = payload;
    std::string dumped = msg.dump();
    {
        std::lock_guard<std::mutex> lk(queueMu_);
        uiQueue_.push_back(std::move(dumped));
    }
    if (hwnd_) {
        PostMessageW(hwnd_, WM_DP_BRIDGE_DISPATCH, 0, 0);
    }
}

void BridgeController::drainUiQueue() {
    std::vector<std::string> batch;
    {
        std::lock_guard<std::mutex> lk(queueMu_);
        batch.swap(uiQueue_);
    }
    for (const auto& s : batch) {
        if (postFn_) postFn_(s);
    }
}

void BridgeController::sendResponse(const std::string& reqId, bool ok, const Json& data, const std::string& error) {
    Json msg = Json::object();
    msg["type"] = "response";
    msg["id"] = reqId;
    msg["ok"] = ok;
    if (ok) {
        msg["result"] = data;
    } else {
        msg["error"] = error;
    }
    if (postFn_) postFn_(msg.dump());
}

std::string BridgeController::openFileDialog(const std::string& filterType) {
    Microsoft::WRL::ComPtr<IFileOpenDialog> dlg;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) {
        return {};
    }

    if (filterType == "icon") {
        COMDLG_FILTERSPEC spec[] = {{L"Windows Icon (*.ico)", L"*.ico"}, {L"All Files (*.*)", L"*.*"}};
        dlg->SetFileTypes(2, spec);
    } else if (filterType == "exe" || filterType == "bundle") {
        COMDLG_FILTERSPEC spec[] = {{L"Executables (*.exe)", L"*.exe"}, {L"All Files (*.*)", L"*.*"}};
        dlg->SetFileTypes(2, spec);
    } else if (filterType == "pfx") {
        COMDLG_FILTERSPEC spec[] = {{L"PKCS #12 Certificate (*.pfx)", L"*.pfx"}, {L"All Files (*.*)", L"*.*"}};
        dlg->SetFileTypes(2, spec);
    } else if (filterType == "dpproj") {
        COMDLG_FILTERSPEC spec[] = {{L"DualPack Project (*.dpproj)", L"*.dpproj"}, {L"All Files (*.*)", L"*.*"}};
        dlg->SetFileTypes(2, spec);
    } else if (filterType == "any") {
        COMDLG_FILTERSPEC spec[] = {{L"All Files (*.*)", L"*.*"}};
        dlg->SetFileTypes(1, spec);
    } else {
        COMDLG_FILTERSPEC spec[] = {
            {L"Supported Payloads (*.exe;*.dll;*.bat;*.cmd;*.ps1;*.vbs;*.sys)", L"*.exe;*.dll;*.bat;*.cmd;*.ps1;*.vbs;*.sys"},
            {L"All Files (*.*)", L"*.*"}
        };
        dlg->SetFileTypes(2, spec);
    }

    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_FILEMUSTEXIST | FOS_FORCEFILESYSTEM);

    if (SUCCEEDED(dlg->Show(hwnd_))) {
        Microsoft::WRL::ComPtr<IShellItem> item;
        if (SUCCEEDED(dlg->GetResult(&item)) && item) {
            PWSTR path = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                std::string res = wideToUtf8(path);
                CoTaskMemFree(path);
                return res;
            }
        }
    }
    return {};
}

std::string BridgeController::saveFileDialog(const std::string& defaultName, const std::string& filterType) {
    Microsoft::WRL::ComPtr<IFileSaveDialog> dlg;
    if (FAILED(CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) {
        return {};
    }
    if (filterType == "dpproj") {
        COMDLG_FILTERSPEC spec[] = {{L"DualPack Project (*.dpproj)", L"*.dpproj"}};
        dlg->SetFileTypes(1, spec);
        dlg->SetDefaultExtension(L"dpproj");
    } else {
        COMDLG_FILTERSPEC spec[] = {{L"Windows Executable (*.exe)", L"*.exe"}};
        dlg->SetFileTypes(1, spec);
        dlg->SetDefaultExtension(L"exe");
    }
    if (!defaultName.empty()) {
        dlg->SetFileName(utf8ToWide(defaultName).c_str());
    }
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_OVERWRITEPROMPT | FOS_FORCEFILESYSTEM);

    if (SUCCEEDED(dlg->Show(hwnd_))) {
        Microsoft::WRL::ComPtr<IShellItem> item;
        if (SUCCEEDED(dlg->GetResult(&item)) && item) {
            PWSTR path = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                std::string res = wideToUtf8(path);
                CoTaskMemFree(path);
                return res;
            }
        }
    }
    return {};
}

BuildRequest BridgeController::parseBuildRequestParams(const Json& params) {
    BuildRequest req;
    req.runtimeStubPath = getExeDirectory() / L"DualPackRuntime.exe";
    req.outputExePath = utf8ToWide(params["outputPath"].asString());
    req.customExtensionsCsv = params["customExtensions"].asString();
    req.profile = BundlerEngine::profileFromName(params["profile"].asStringOr("Balanced"));
    req.protectionFlags = static_cast<uint32_t>(params["protectionFlags"].asInt(0));
    if (params.contains("protectionPolicy") && params["protectionPolicy"].isObject()) {
        auto polExp = ProtectionConfig::fromJsonStrict(params["protectionPolicy"]);
        if (polExp) {
            req.protectionPolicy = std::move(polExp.value);
        } else {
            Logger::instance().warn("Bridge", "Rejected invalid protectionPolicy: " + polExp.error);
        }
    }
    req.compression = compressionAlgoFromName(params["compression"].asStringOr("mszip"));
    req.launchMode = static_cast<LaunchMode>(params["launchMode"].asInt(2));
    req.workingDirMode = static_cast<WorkingDirMode>(params["workingDirMode"].asInt(0));
    req.singleInstance = params["singleInstance"].asBool(false);
    req.randomizeStagingPaths = params["randomizeStagingPaths"].asBool(true);
    req.mutexName = params["mutexName"].asString();
    req.packageVersion = static_cast<uint32_t>(params["packageVersion"].asInt(1));
    req.keyMode = static_cast<KeyProtectionMode>(params["keyMode"].asInt(1));
    req.passphrase = params["passphrase"].asString();
    req.metadata = ExeMetadata::fromJson(params["metadata"]);
    req.executionLevel = executionLevelFromName(params["executionLevel"].asStringOr("asInvoker"));
    req.restoreDefaultIcon = params["restoreDefaultIcon"].asBool(false);
    req.requireSignedOutputCheck = params["requireSignedOutputCheck"].asBool(false);

    if (params["customEnvVars"].isObject()) {
        for (const auto& [k, v] : params["customEnvVars"].asObject()) {
            req.customEnvVars[k] = v.asString();
        }
    }
    if (params["signing"].isObject()) {
        const auto& s = params["signing"];
        req.signing.mode = signingModeFromName(s["mode"].asStringOr("none"));
        req.signing.pfxPath = utf8ToWide(s["pfxPath"].asString());
        req.signing.pfxPassword = s["pfxPassword"].asString();
        req.signing.selfSignedSubject = s["selfSignedSubject"].asStringOr("CN=DualPack Local Dev");
        req.signing.timestampUrl = s["timestampUrl"].asString();
    }

    std::string iconMode = params["iconMode"].asStringOr("default");
    std::string iconPath = params["iconPath"].asString();
    if (iconMode == "ico" && !iconPath.empty()) {
        req.customIconPath = utf8ToWide(iconPath);
    } else if (iconMode == "exe" && !cachedExtractedIconBytes_.empty()) {
        req.extractedIconBytes = cachedExtractedIconBytes_;
    } else if (iconMode == "default") {
        req.restoreDefaultIcon = true;
    }

    for (const auto& pj : params["payloads"].asArray()) {
        PayloadInputSpec spec;
        spec.sourcePath = utf8ToWide(pj["sourcePath"].asString());
        spec.virtualName = pj["virtualName"].asString();
        spec.payloadType = pj["payloadType"].asString();
        spec.arguments = pj["arguments"].asString();
        spec.dllEntryPoint = pj["dllEntryPoint"].asStringOr("DualPackPluginMain");
        spec.waitForExit = pj["waitForExit"].asBool(true);
        spec.extractOnly = pj["extractOnly"].asBool(false);
        req.payloads.push_back(std::move(spec));
    }
    return req;
}

void BridgeController::handleWebMessage(const std::string& rawJson, const std::vector<std::wstring>& droppedPaths) {
    auto jExp = Json::parse(rawJson);
    if (!jExp || !jExp.value.isObject()) return;

    const Json& msg = jExp.value;
    std::string reqId = msg["id"].asString();
    std::string method = msg["method"].asString();
    const Json& params = msg["params"];

    if (method == "getInitialState") {
        Json data = Json::object();
        auto records = history_.listRecords();
        Json histArr = Json::array();
        for (const auto& r : records) histArr.push_back(r.toJson());
        data["history"] = std::move(histArr);
        data["settings"] = history_.loadSettings();

        auto stubPath = getExeDirectory() / L"DualPackRuntime.exe";
        data["runtimeStubReady"] = std::filesystem::exists(stubPath);
        data["runtimeStubPath"] = wideToUtf8(stubPath.wstring());
        data["cngSelfTestOk"] = CryptoEngine::runSelfTests().ok;

        auto features = BundlerEngine::describeProtectionFeatures(BundlerEngine::flagsForProfile(ProtectionProfileKind::Balanced));
        Json featArr = Json::array();
        for (const auto& f : features) featArr.push_back(f.toJson());
        data["protectionFeatures"] = std::move(featArr);

        Json logsArr = Json::array();
        for (const auto& le : Logger::instance().recentEntries(150)) {
            Json lj = Json::object();
            lj["timestamp"] = le.timestamp;
            lj["level"] = logLevelName(le.level);
            lj["category"] = le.category;
            lj["message"] = le.message;
            logsArr.push_back(std::move(lj));
        }
        data["logs"] = std::move(logsArr);

        // Include default icon preview
        auto defIco = IconEditor::buildDefaultIcoBytes();
        Json icoJson = Json::object();
        icoJson["previewDataUrl"] = "data:image/x-icon;base64," + IconEditor::base64Encode(defIco.data(), defIco.size());
        Json frames = Json::array();
        for (int s : {16, 32, 48}) {
            Json fj = Json::object();
            fj["width"] = static_cast<int64_t>(s);
            fj["height"] = static_cast<int64_t>(s);
            fj["bitCount"] = 32;
            frames.push_back(std::move(fj));
        }
        icoJson["frames"] = std::move(frames);
        data["defaultIcon"] = std::move(icoJson);

        sendResponse(reqId, true, data);
        return;
    }

    if (method == "pickFile") {
        std::string filter = params["filter"].asStringOr("payload");
        std::string p = openFileDialog(filter);
        Json data = Json::object();
        data["path"] = p;
        data["cancelled"] = p.empty();
        sendResponse(reqId, true, data);
        return;
    }

    if (method == "pickSaveExe") {
        std::string defName = params["defaultName"].asStringOr("DualPackBundle.exe");
        std::string p = saveFileDialog(defName, "exe");
        Json data = Json::object();
        data["path"] = p;
        data["cancelled"] = p.empty();
        sendResponse(reqId, true, data);
        return;
    }

    if (method == "saveProject") {
        std::string p = saveFileDialog("bundle.dpproj", "dpproj");
        if (p.empty()) {
            Json d = Json::object();
            d["cancelled"] = true;
            sendResponse(reqId, true, d);
            return;
        }
        auto req = parseBuildRequestParams(params);
        std::string dumped = req.toProjectJson().dump(2);
        auto res = writeFileBytes(utf8ToWide(p), reinterpret_cast<const uint8_t*>(dumped.data()), dumped.size());
        Json d = Json::object();
        d["cancelled"] = false;
        d["path"] = p;
        sendResponse(reqId, res.ok, d, res.message);
        return;
    }

    if (method == "loadProject") {
        std::string p = openFileDialog("dpproj");
        if (p.empty()) {
            Json d = Json::object();
            d["cancelled"] = true;
            sendResponse(reqId, true, d);
            return;
        }
        auto bytesExp = readFileBytes(utf8ToWide(p), 4 * 1024 * 1024);
        if (!bytesExp) {
            sendResponse(reqId, false, Json::object(), bytesExp.error);
            return;
        }
        auto projJsonExp = Json::parse(std::string(bytesExp.value.begin(), bytesExp.value.end()));
        if (!projJsonExp) {
            sendResponse(reqId, false, Json::object(), projJsonExp.error);
            return;
        }
        Json d = Json::object();
        d["cancelled"] = false;
        d["path"] = p;
        d["project"] = projJsonExp.value;
        sendResponse(reqId, true, d);
        return;
    }

    if (method == "resolveDroppedFile") {
        if (droppedPaths.empty()) {
            sendResponse(reqId, false, Json::object(), "No file path received from drop event");
            return;
        }
        std::string customExts = params["customExtensions"].asString();
        auto info = CompatibilityEngine::inspectFile(droppedPaths[0], customExts);
        sendResponse(reqId, true, info.toJson());
        return;
    }

    if (method == "inspectPayload") {
        std::string pathStr = params["path"].asString();
        std::string customExts = params["customExtensions"].asString();
        auto info = CompatibilityEngine::inspectFile(utf8ToWide(pathStr), customExts);
        sendResponse(reqId, true, info.toJson());
        return;
    }

    if (method == "inspectIcon") {
        std::string pathStr = params["path"].asString();
        auto icoExp = IconEditor::inspectIcoFile(utf8ToWide(pathStr));
        if (!icoExp) {
            sendResponse(reqId, false, Json::object(), icoExp.error);
            return;
        }
        cachedExtractedIconBytes_.clear();
        Json data = Json::object();
        data["previewDataUrl"] = icoExp.value.previewDataUrl;
        Json frames = Json::array();
        for (const auto& f : icoExp.value.frames) {
            Json fj = Json::object();
            fj["width"] = static_cast<int64_t>(f.width);
            fj["height"] = static_cast<int64_t>(f.height);
            fj["bitCount"] = static_cast<int64_t>(f.bitCount);
            fj["isPng"] = f.isPng;
            frames.push_back(std::move(fj));
        }
        data["frames"] = std::move(frames);
        sendResponse(reqId, true, data);
        return;
    }

    if (method == "extractIconFromExe") {
        std::string pathStr = params["path"].asString();
        auto icoExp = IconEditor::extractIconFromExecutable(utf8ToWide(pathStr));
        if (!icoExp) {
            sendResponse(reqId, false, Json::object(), icoExp.error);
            return;
        }
        cachedExtractedIconBytes_ = icoExp.value.rawIcoBytes;
        Json data = Json::object();
        data["previewDataUrl"] = icoExp.value.previewDataUrl;
        data["sourceExe"] = pathStr;
        Json frames = Json::array();
        for (const auto& f : icoExp.value.frames) {
            Json fj = Json::object();
            fj["width"] = static_cast<int64_t>(f.width);
            fj["height"] = static_cast<int64_t>(f.height);
            fj["bitCount"] = static_cast<int64_t>(f.bitCount);
            fj["isPng"] = f.isPng;
            frames.push_back(std::move(fj));
        }
        data["frames"] = std::move(frames);
        sendResponse(reqId, true, data);
        return;
    }

    if (method == "clearExtractedIcon") {
        cachedExtractedIconBytes_.clear();
        sendResponse(reqId, true, Json::object());
        return;
    }

    if (method == "readMetadataFromExe") {
        std::string pathStr = params["path"].asString();
        auto mExp = MetadataEditor::readMetadata(utf8ToWide(pathStr));
        if (!mExp) {
            sendResponse(reqId, false, Json::object(), mExp.error);
            return;
        }
        sendResponse(reqId, true, mExp.value.toJson());
        return;
    }

    if (method == "getProfileFlags") {
        std::string prof = params["profile"].asString();
        auto kind = BundlerEngine::profileFromName(prof);
        uint32_t flags = BundlerEngine::flagsForProfile(kind);
        auto feats = BundlerEngine::describeProtectionFeatures(flags);
        Json data = Json::object();
        data["flags"] = static_cast<int64_t>(flags);
        Json arr = Json::array();
        for (const auto& f : feats) arr.push_back(f.toJson());
        data["features"] = std::move(arr);
        sendResponse(reqId, true, data);
        return;
    }

    if (method == "runProtectionDiagnostics") {
        ProtectionConfig cfg;
        if (params.contains("protectionPolicy") && params["protectionPolicy"].isObject()) {
            auto polExp = ProtectionConfig::fromJsonStrict(params["protectionPolicy"]);
            if (!polExp) {
                sendResponse(reqId, false, Json::object(), "Invalid protectionPolicy: " + polExp.error);
                return;
            }
            cfg = std::move(polExp.value);
        }
        auto polStr = cfg.toJson().dump();
        auto polHash = CryptoEngine::sha256(reinterpret_cast<const uint8_t*>(polStr.data()), polStr.size());
        auto rep = ProtectionOrchestrator::evaluateLive(cfg, {}, polHash.ok ? &polHash.value : nullptr);
        auto plat = PlatformSecurity::collectLiveSnapshot();
        Json out = Json::object();
        out["assessment"] = rep.toJson();
        Json platJson = Json::object();
        platJson["hvci"] = plat.hvci.toJson();
        platJson["tpm20"] = plat.tpm20.toJson();
        platJson["ftpm"] = plat.ftpm.toJson();
        platJson["secure_boot"] = plat.secureBoot.toJson();
        platJson["iommu"] = plat.iommu.toJson();
        platJson["vbs"] = plat.vbs.toJson();
        platJson["memory_integrity"] = plat.memoryIntegrity.toJson();
        out["platformSnapshot"] = std::move(platJson);
        out["signatureDbCount"] = static_cast<int64_t>(BinarySignatureDatabase::loadBuiltinVerified().entries().size());
        auto ws = WindowsVersionEngine::collectLiveSnapshot();
        Json wj = Json::object();
        wj["rtlBuild"] = static_cast<int64_t>(ws.rtlBuild);
        wj["kuserBuild"] = static_cast<int64_t>(ws.kuserBuild);
        wj["ntoskrnlBuild"] = static_cast<int64_t>(ws.ntoskrnlBuild);
        wj["ntdllBuild"] = static_cast<int64_t>(ws.ntdllBuild);
        wj["registryBuild"] = static_cast<int64_t>(ws.registryBuild);
        wj["architecture"] = ws.architecture;
        out["windowsSnapshot"] = std::move(wj);
        sendResponse(reqId, true, out);
        return;
    }

    if (method == "listPresets") {
        Json arr = Json::array();
        for (const auto& p : presetMgr_.listPresets()) arr.push_back(p.toJson(true));
        Json data = Json::object();
        data["presets"] = std::move(arr);
        sendResponse(reqId, true, data);
        return;
    }

    if (method == "savePreset") {
        auto cfgExp = ProtectionConfig::fromJsonStrict(params["config"]);
        if (!cfgExp) {
            sendResponse(reqId, false, Json::object(), cfgExp.error);
            return;
        }
        ProtectionPreset p;
        p.name = params["name"].asString();
        p.description = params["description"].asString();
        p.config = std::move(cfgExp.value);
        auto res = presetMgr_.savePreset(p);
        sendResponse(reqId, res.ok, Json::object(), res.message);
        return;
    }

    if (method == "renamePreset") {
        auto res = presetMgr_.renamePreset(params["oldName"].asString(), params["newName"].asString());
        sendResponse(reqId, res.ok, Json::object(), res.message);
        return;
    }

    if (method == "duplicatePreset") {
        auto res = presetMgr_.duplicatePreset(params["sourceName"].asString(), params["newName"].asString());
        sendResponse(reqId, res.ok, Json::object(), res.message);
        return;
    }

    if (method == "deletePreset") {
        auto res = presetMgr_.deletePreset(params["name"].asString());
        sendResponse(reqId, res.ok, Json::object(), res.message);
        return;
    }

    if (method == "comparePresets") {
        auto left = presetMgr_.getPreset(params["leftName"].asString());
        auto right = presetMgr_.getPreset(params["rightName"].asString());
        if (!left || !right) {
            sendResponse(reqId, false, Json::object(), !left ? left.error : right.error);
            return;
        }
        auto diffs = PresetManager::compareConfigs(left.value.config, right.value.config);
        Json arr = Json::array();
        for (const auto& d : diffs) arr.push_back(d.toJson());
        Json data = Json::object();
        data["diffs"] = std::move(arr);
        sendResponse(reqId, true, data);
        return;
    }

    if (method == "exportPreset") {
        std::string name = params["name"].asString();
        std::string outPath = saveFileDialog(name + ".dppreset.json", "any");
        if (outPath.empty()) {
            Json d = Json::object();
            d["cancelled"] = true;
            sendResponse(reqId, true, d);
            return;
        }
        auto res = presetMgr_.exportPresetToFile(name, utf8ToWide(outPath));
        Json d = Json::object();
        d["path"] = outPath;
        sendResponse(reqId, res.ok, d, res.message);
        return;
    }

    if (method == "importPreset") {
        std::string inPath = openFileDialog("any");
        if (inPath.empty()) {
            Json d = Json::object();
            d["cancelled"] = true;
            sendResponse(reqId, true, d);
            return;
        }
        auto imp = presetMgr_.importPresetFromFile(utf8ToWide(inPath), true);
        if (!imp) {
            sendResponse(reqId, false, Json::object(), imp.error);
            return;
        }
        sendResponse(reqId, true, imp.value.toJson(true));
        return;
    }

    if (method == "encryptWebhookUrl") {
        std::string url = params["url"].asString();
        bool blockPriv = params["blockPrivateNetworks"].asBool(true);
        auto vr = WebhookSecurity::validateWebhookUrl(url, blockPriv);
        if (!vr) {
            sendResponse(reqId, false, Json::object(), vr.message);
            return;
        }
        auto enc = WebhookSecurity::encryptUrlDpapi(url);
        SecureZeroMemory(url.data(), url.size());
        if (!enc) {
            sendResponse(reqId, false, Json::object(), enc.error);
            return;
        }
        Json d = Json::object();
        d["encryptedUrlB64"] = enc.value;
        d["redacted"] = WebhookSecurity::redactUrlForLogs(params["url"].asString());
        sendResponse(reqId, true, d);
        return;
    }

    if (method == "previewWebhook") {
        WebhookEndpointConfig ep;
        ep.displayName = params["displayName"].asStringOr("DualPack Webhook");
        ep.provider = params["provider"].asStringOr("discord");
        ep.templateKind = params["templateKind"].asStringOr("startup");
        ep.customTemplate = params["customTemplate"].asString();
        ProtectionEvent ev;
        ev.eventId = "EVT-PREVIEW";
        ev.eventType = "ManualTest";
        ev.module = "webhook_center";
        ev.severity = "info";
        ev.timestamp = currentUtcTimestampIso();
        ev.policy = "preview";
        ev.action = "allowed";
        ev.evidence = "Preview test payload";
        auto ctx = PlaceholderEngine::buildDefaultContext();
        ctx["app_name"] = params["appName"].asStringOr("DualPack Bundle");
        ctx["app_version"] = "1.0.0.0";
        ctx["status"] = "ready";
        ctx["detections"] = "none";
        ctx["integrity_status"] = "Valid";
        ctx["integrity_algorithm"] = "CRC32+CRC64+SHA256";
        ctx["webhook_name"] = ep.displayName;
        auto formatted = WebhookFormatter::formatPayload(ep, ev, ctx);
        if (!formatted) {
            sendResponse(reqId, false, Json::object(), formatted.error);
            return;
        }
        Json d = Json::object();
        d["payload"] = formatted.value;
        sendResponse(reqId, true, d);
        return;
    }

    if (method == "testWebhook") {
        WebhookEndpointConfig ep;
        ep.id = params["id"].asStringOr("test");
        ep.displayName = params["displayName"].asStringOr("DualPack Test");
        ep.provider = params["provider"].asStringOr("discord");
        ep.enabled = true;
        ep.encryptedUrlB64 = params["encryptedUrlB64"].asString();
        ep.templateKind = params["templateKind"].asStringOr("startup");
        ep.customTemplate = params["customTemplate"].asString();
        ep.maxRetries = 1;
        ep.timeoutMs = static_cast<uint32_t>(params["timeoutMs"].asInt(5000));
        ep.blockPrivateNetworks = params["blockPrivateNetworks"].asBool(true);
        ProtectionEvent ev;
        ev.eventId = "EVT-MANUAL-TEST";
        ev.eventType = "ManualTest";
        ev.module = "webhook_center";
        ev.severity = "info";
        ev.timestamp = currentUtcTimestampIso();
        ev.policy = "test";
        ev.action = "allowed";
        ev.evidence = "Manual webhook verification from DualPack UI";
        auto st = uiWebhookEngine_.sendNow(ep, ev, {{"app_name", "DualPack"}, {"status", "test_ok"}});
        sendResponse(reqId, st.success, st.toJson(), st.success ? "" : st.detail);
        return;
    }

    if (method == "getEventHistory") {
        Json evArr = Json::array();
        for (const auto& e : ProtectionEventBus::instance().recentEvents(100)) evArr.push_back(e.toJson());
        Json delArr = Json::array();
        for (const auto& d : uiWebhookEngine_.recentDeliveries(50)) delArr.push_back(d.toJson());
        Json out = Json::object();
        out["events"] = std::move(evArr);
        out["deliveries"] = std::move(delArr);
        sendResponse(reqId, true, out);
        return;
    }

    if (method == "getProcessProtectionStatus") {
        ProcessProtectionConfig ppCfg;
        if (params.contains("processProtection") && params["processProtection"].isObject()) {
            auto exp = ProcessProtectionConfig::fromJsonStrict(params["processProtection"]);
            if (exp) ppCfg = std::move(exp.value);
        } else {
            ppCfg.enabled = true;
            ppCfg.mode = "audit";
        }
        auto snap = ProcessProtection::captureLiveSnapshot(ppCfg);
        Json out = Json::object();
        out["processSnapshot"] = snap.toJson();
        Json kids = Json::array();
        for (const auto& c : ChildProcessProtectionManager::globalInstance().snapshotRecords()) {
            kids.push_back(c.toJson());
        }
        out["childProcesses"] = std::move(kids);
        sendResponse(reqId, true, out);
        return;
    }

    if (method == "analyzeBinary") {
        std::string pathStr = params["path"].asString();
        std::string passphrase = params["passphrase"].asString();
        auto path = std::filesystem::path(utf8ToWide(pathStr));
        if (!std::filesystem::exists(path)) {
            sendResponse(reqId, false, Json::object(), "Target binary does not exist");
            return;
        }
        auto diag = IntegrityVerifier::diagnoseBundle(path, passphrase);
        sendResponse(reqId, true, diag.toJson());
        return;
    }

    if (method == "startBuild") {
        if (buildRunning_.load()) {
            sendResponse(reqId, false, Json::object(), "A build is already in progress");
            return;
        }
        if (buildThread_.joinable()) buildThread_.join();

        BuildRequest req = parseBuildRequestParams(params);

        cancelFlag_.store(false);
        buildRunning_.store(true);
        sendResponse(reqId, true, Json::object());

        buildThread_ = std::jthread([this, req](std::stop_token) {
            auto rep = BundlerEngine::build(
                req,
                &cancelFlag_,
                [this](int pct, const std::string& stage) {
                    Json p = Json::object();
                    p["percent"] = pct;
                    p["stage"] = stage;
                    postEventToUi("buildProgress", p);
                });

            BuildHistoryRecord hRec;
            hRec.buildId = rep.buildId;
            hRec.timestamp = rep.timestamp;
            hRec.outputPath = rep.outputExePath;
            hRec.profileName = rep.profileName;
            hRec.sourceTotalBytes = rep.sourceTotalBytes;
            hRec.finalExeBytes = rep.finalExeBytes;
            hRec.compressionRatio = rep.compressionRatio;
            hRec.durationMs = rep.durationMs;
            hRec.success = rep.success;
            hRec.verified = rep.allVerificationsPassed;
            hRec.outputSha256 = rep.outputSha256;
            hRec.summary = rep.success ? "Build and mandatory verification succeeded" : rep.errorMessage;
            history_.addRecord(hRec);

            buildRunning_.store(false);
            postEventToUi("buildComplete", rep.toJson());
        });
        return;
    }

    if (method == "cancelBuild") {
        cancelFlag_.store(true);
        sendResponse(reqId, true, Json::object());
        return;
    }

    if (method == "launchMonitoredBundle") {
        if (monitorRunning_.load()) {
            sendResponse(reqId, false, Json::object(), "A monitored runtime session is already active");
            return;
        }
        std::filesystem::path target = utf8ToWide(params["path"].asString());
        if (!std::filesystem::exists(target)) {
            sendResponse(reqId, false, Json::object(), "Bundle executable not found");
            return;
        }
        auto diagPre = IntegrityVerifier::diagnoseBundle(target, params["passphrase"].asString());
        if (!diagPre.overallPassed) {
            sendResponse(reqId, false, Json::object(), "Refusing to run unverified bundle");
            return;
        }
        if (monitorThread_.joinable()) monitorThread_.join();
        monitorRunning_.store(true);
        std::string pass = params["passphrase"].asString();
        sendResponse(reqId, true, Json::object());

        monitorThread_ = std::jthread([this, target, pass](std::stop_token) {
            auto rtRep = RuntimeEngine::executeBundle(
                target,
                pass,
                true,
                [this](const std::vector<PayloadExecStatus>& statuses) {
                    Json arr = Json::array();
                    for (const auto& s : statuses) arr.push_back(s.toJson());
                    Json p = Json::object();
                    p["statuses"] = std::move(arr);
                    postEventToUi("runtimeMonitorUpdate", p);
                });
            monitorRunning_.store(false);
            postEventToUi("runtimeMonitorComplete", rtRep.toJson());
        });
        return;
    }

    if (method == "openOutputFolder") {
        std::filesystem::path target = utf8ToWide(params["path"].asString());
        if (!std::filesystem::exists(target)) {
            sendResponse(reqId, false, Json::object(), "Output file does not exist");
            return;
        }
        std::wstring arg = L"/select,\"" + target.wstring() + L"\"";
        ShellExecuteW(hwnd_, L"open", L"explorer.exe", arg.c_str(), nullptr, SW_SHOWNORMAL);
        sendResponse(reqId, true, Json::object());
        return;
    }

    if (method == "saveSettings") {
        auto res = history_.saveSettings(params["settings"]);
        sendResponse(reqId, res.ok, Json::object(), res.message);
        return;
    }

    if (method == "clearHistory") {
        history_.clearRecords();
        sendResponse(reqId, true, Json::object());
        return;
    }

    if (method == "getKernelDriverStatus") {
        std::string customPath = params["driverPath"].asString();
        auto env = KernelDriverClient::queryHostEnvironment(customPath);
        if (env.deviceReachable && !KernelDriverClient::globalInstance().isConnected()) {
            (void)KernelDriverClient::globalInstance().connect();
        }
        auto live = KernelDriverClient::globalInstance().queryStatus();
        Json d = Json::object();
        d["hostEnv"] = env.toJson();
        d["liveStatus"] = live.toJson();
        sendResponse(reqId, true, d);
        return;
    }

    if (method == "installKernelDriver") {
        std::string customPath = params["driverPath"].asString();
        auto res = KernelDriverClient::globalInstance().installAndStartService(customPath);
        auto env = KernelDriverClient::queryHostEnvironment(customPath);
        auto live = KernelDriverClient::globalInstance().queryStatus();
        Json d = Json::object();
        d["hostEnv"] = env.toJson();
        d["liveStatus"] = live.toJson();
        d["message"] = res ? res.value : res.error;
        sendResponse(reqId, static_cast<bool>(res), d, res ? "" : res.error);
        return;
    }

    if (method == "stopKernelDriver") {
        auto res = KernelDriverClient::globalInstance().stopAndUninstallService();
        auto env = KernelDriverClient::queryHostEnvironment(params["driverPath"].asString());
        auto live = KernelDriverClient::globalInstance().queryStatus();
        Json d = Json::object();
        d["hostEnv"] = env.toJson();
        d["liveStatus"] = live.toJson();
        d["message"] = res ? res.value : res.error;
        sendResponse(reqId, static_cast<bool>(res), d, res ? "" : res.error);
        return;
    }

    if (method == "pollKernelEvents") {
        auto events = KernelDriverClient::globalInstance().pollAndPublishEvents();
        auto live = KernelDriverClient::globalInstance().queryStatus();
        Json d = Json::object();
        d["events"] = std::move(events);
        d["liveStatus"] = live.toJson();
        sendResponse(reqId, true, d);
        return;
    }

    if (method == "clearLogs") {
        Logger::instance().clearRecent();
        sendResponse(reqId, true, Json::object());
        return;
    }

    sendResponse(reqId, false, Json::object(), "Unknown bridge method: " + method);
}

} // namespace dp
