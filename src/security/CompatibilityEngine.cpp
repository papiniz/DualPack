#include "security/CompatibilityEngine.hpp"
#include "core/Paths.hpp"
#include "crypto/CryptoEngine.hpp"
#include "metadata/MetadataEditor.hpp"
#include "security/IntegrityVerifier.hpp"

#include <Windows.h>
#include <algorithm>
#include <cctype>
#include <sstream>

namespace dp {

static std::string toLowerAscii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string CompatibilityEngine::classifyExtension(const std::string& extLower, const std::string& customExtensionsCsv) {
    if (extLower == ".exe") return "exe";
    if (extLower == ".dll") return "dll";
    if (extLower == ".bat") return "bat";
    if (extLower == ".cmd") return "cmd";
    if (extLower == ".ps1") return "ps1";
    if (extLower == ".vbs") return "vbs";
    if (extLower == ".sys") return "sys";

    // Check user-defined extensions list
    if (!customExtensionsCsv.empty()) {
        std::stringstream ss(customExtensionsCsv);
        std::string item;
        while (std::getline(ss, item, ',')) {
            item.erase(std::remove_if(item.begin(), item.end(), [](unsigned char ch) { return std::isspace(ch); }), item.end());
            item = toLowerAscii(item);
            if (!item.empty() && item[0] != '.') item.insert(item.begin(), '.');
            if (item == extLower) return "custom";
        }
    }
    return "unsupported";
}

FileInspectionInfo CompatibilityEngine::inspectFile(const std::filesystem::path& path, const std::string& customExtensionsCsv) {
    FileInspectionInfo info;
    info.originalPath = wideToUtf8(path.wstring());
    info.fileName = wideToUtf8(path.filename().wstring());
    info.extension = toLowerAscii(wideToUtf8(path.extension().wstring()));

    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || !std::filesystem::is_regular_file(path, ec)) {
        info.rejectionReason = "File does not exist or is not a regular file";
        return info;
    }
    info.exists = true;
    info.fileSize = std::filesystem::file_size(path, ec);
    if (ec || info.fileSize == 0) {
        info.rejectionReason = "File is empty or unreadable";
        return info;
    }
    if (info.fileSize > kDefaultMaxPayloadBytes) {
        info.rejectionReason = "File exceeds 1 GiB payload limit";
        return info;
    }

    auto hashExp = CryptoEngine::sha256File(path);
    if (!hashExp) {
        info.rejectionReason = "Failed to compute SHA-256: " + hashExp.error;
        return info;
    }
    info.sha256 = CryptoEngine::toHex(hashExp.value.data(), hashExp.value.size());

    info.detectedType = classifyExtension(info.extension, customExtensionsCsv);
    if (info.detectedType == "unsupported") {
        // Still allow if user explicitly specifies custom type? No — reject silently unsupported types per Section 13.F!
        info.rejectionReason = "Unsupported extension '" + info.extension + "'. Add it in custom allowed extensions to bundle.";
        return info;
    }

    if (info.detectedType == "exe" || info.detectedType == "dll" || info.detectedType == "sys") {
        info.peAnalysis = PeAnalyzer::analyzeFile(path);
        if (!info.peAnalysis.isValidPe) {
            info.rejectionReason = "Corrupt or invalid PE header: " + info.peAnalysis.error;
            return info;
        }
        info.architecture = info.peAnalysis.architecture;
        for (const auto& imp : info.peAnalysis.imports) {
            info.dependencies.push_back(imp.dllName);
        }

        auto metaExp = MetadataEditor::readMetadata(path);
        if (metaExp) {
            info.fileVersion = metaExp.value.fileVersion;
            info.fileDescription = metaExp.value.fileDescription;
        }

        if (info.detectedType == "sys") {
            if (!info.peAnalysis.isDriver) {
                info.warnings.push_back("SYS file does not use Native driver subsystem");
            }
            auto sig = IntegrityVerifier::verifyAuthenticode(path);
            if (!sig.isValid) {
                info.warnings.push_back("Unsigned kernel driver: Windows Driver Signature Enforcement blocks unsigned .sys loading unless test-signing is enabled");
            }
            info.warnings.push_back("Kernel driver loading via Service Control Manager requires Administrator elevation");
        } else if (info.detectedType == "dll") {
            bool hasPluginExport = std::find(info.peAnalysis.exportNames.begin(), info.peAnalysis.exportNames.end(), "DualPackPluginMain") != info.peAnalysis.exportNames.end();
            if (!hasPluginExport) {
                info.warnings.push_back("DLL does not export DualPackPluginMain; runtime will invoke DllMain via LoadLibraryW");
            }
            if (info.architecture != "x64") {
                info.rejectionReason = "In-process DLL plugin requires x64 architecture matching DualPackRuntime.exe (detected: " + info.architecture + ")";
                return info;
            }
        } else if (info.architecture == "ARM64") {
            info.warnings.push_back("ARM64 executable requires an ARM64 Windows host or emulation layer");
        }

        info.vmCompatibility = "Launch policy & manifest assertions execute in Custom VM; native " + info.architecture + " machine code runs natively via Windows OS loader.";
    } else if (info.detectedType == "bat" || info.detectedType == "cmd" || info.detectedType == "ps1" || info.detectedType == "vbs") {
        info.architecture = "Script";
        info.fileDescription = "Windows Script (" + info.detectedType + ")";
        info.vmCompatibility = "Launch policy & integrity verification run in Custom VM; script body executes via native Windows script host.";
        if (info.detectedType == "ps1") {
            info.dependencies.push_back("powershell.exe");
        } else if (info.detectedType == "vbs") {
            info.dependencies.push_back("cscript.exe");
        } else {
            info.dependencies.push_back("cmd.exe");
        }
    } else {
        info.architecture = "Custom";
        info.fileDescription = "User-defined payload (" + info.extension + ")";
        info.vmCompatibility = "Launch policy runs in Custom VM; opened via ShellExecuteExW default handler.";
    }

    info.compatible = true;
    return info;
}

Json FileInspectionInfo::toJson() const {
    Json j = Json::object();
    j["exists"] = exists;
    j["compatible"] = compatible;
    j["fileName"] = fileName;
    j["extension"] = extension;
    j["detectedType"] = detectedType;
    j["originalPath"] = originalPath;
    j["fileSize"] = static_cast<int64_t>(fileSize);
    j["sha256"] = sha256;
    j["fileVersion"] = fileVersion;
    j["fileDescription"] = fileDescription;
    j["architecture"] = architecture;
    j["vmCompatibility"] = vmCompatibility;
    j["rejectionReason"] = rejectionReason;

    Json deps = Json::array();
    for (const auto& d : dependencies) deps.push_back(d);
    j["dependencies"] = std::move(deps);

    Json warns = Json::array();
    for (const auto& w : warnings) warns.push_back(w);
    j["warnings"] = std::move(warns);

    return j;
}

} // namespace dp
