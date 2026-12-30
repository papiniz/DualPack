#include "bundler/BundlerEngine.hpp"
#include "core/Json.hpp"
#include "core/Paths.hpp"
#include "logging/Logger.hpp"
#include "security/CodeSigner.hpp"
#include "security/IntegrityVerifier.hpp"

#include <Windows.h>
#include <iostream>
#include <string>
#include <vector>

namespace {

void printUsage() {
    std::cout
        << "DualPackCLI v1.0\n"
        << "Usage:\n"
        << "  DualPackCLI build <project.dpproj> [--out=<path>] [--passphrase=<pass>] [--pfx-pass=<pass>]\n"
        << "  DualPackCLI verify <bundle.exe> [--passphrase=<pass>]\n"
        << "  DualPackCLI inspect <pe_or_bundle.exe> [--passphrase=<pass>]\n"
        << "  DualPackCLI create-dev-pfx <out.pfx> [--subject=<dn>] [--password=<pass>]\n";
}

std::string getOpt(const std::vector<std::string>& args, const std::string& prefix) {
    for (const auto& a : args) {
        if (a.rfind(prefix, 0) == 0) return a.substr(prefix.size());
    }
    return {};
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    dp::Logger::instance().init(dp::getAppDataDirectory() / L"cli_logs");

    if (argc < 3) {
        printUsage();
        return 1;
    }

    std::string cmd = dp::wideToUtf8(argv[1]);
    std::filesystem::path target = argv[2];
    std::vector<std::string> opts;
    for (int i = 3; i < argc; ++i) opts.push_back(dp::wideToUtf8(argv[i]));

    if (cmd == "build") {
        auto bytesExp = dp::readFileBytes(target, 4 * 1024 * 1024);
        if (!bytesExp) {
            std::cerr << "Error reading project file: " << bytesExp.error << "\n";
            return 2;
        }
        auto jExp = dp::Json::parse(std::string(bytesExp.value.begin(), bytesExp.value.end()));
        if (!jExp) {
            std::cerr << "Error parsing .dpproj JSON: " << jExp.error << "\n";
            return 2;
        }
        auto reqExp = dp::BuildRequest::fromProjectJson(jExp.value);
        if (!reqExp) {
            std::cerr << "Invalid .dpproj schema: " << reqExp.error << "\n";
            return 2;
        }
        dp::BuildRequest req = std::move(reqExp.value);
        req.runtimeStubPath = dp::getExeDirectory() / L"DualPackRuntime.exe";

        std::string outOverride = getOpt(opts, "--out=");
        if (!outOverride.empty()) req.outputExePath = dp::utf8ToWide(outOverride);
        std::string pass = getOpt(opts, "--passphrase=");
        if (!pass.empty()) req.passphrase = pass;
        std::string pfxPass = getOpt(opts, "--pfx-pass=");
        if (!pfxPass.empty()) req.signing.pfxPassword = pfxPass;

        auto rep = dp::BundlerEngine::build(req, nullptr, [](int pct, const std::string& stage) {
            std::cout << "[" << pct << "%] " << stage << "\n";
        });
        std::cout << rep.toJson().dump(2) << "\n";
        return rep.success ? 0 : 3;
    }

    if (cmd == "verify" || cmd == "inspect") {
        std::string pass = getOpt(opts, "--passphrase=");
        auto diag = dp::IntegrityVerifier::diagnoseBundle(target, pass);
        std::cout << diag.toJson().dump(2) << "\n";
        if (cmd == "verify") return diag.overallPassed ? 0 : 4;
        return diag.peReport.isValidPe ? 0 : 4;
    }

    if (cmd == "create-dev-pfx") {
        std::string subj = getOpt(opts, "--subject=");
        if (subj.empty()) subj = "CN=DualPack Local Dev";
        std::string pass = getOpt(opts, "--password=");
        auto res = dp::CodeSigner::createSelfSignedPfx(target, subj, pass);
        if (!res) {
            std::cerr << "Failed creating dev PFX: " << res.message << "\n";
            return 5;
        }
        std::cout << "Created self-signed PFX: " << dp::wideToUtf8(target.wstring()) << "\n";
        return 0;
    }

    printUsage();
    return 1;
}
