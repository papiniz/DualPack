#include "tests/TestHarness.hpp"
#include "core/Paths.hpp"
#include "pe/PeAnalyzer.hpp"
#include "pe/PeSectionBuilder.hpp"

#include <filesystem>

DP_TEST(Pe_AnalyzeRuntimeAndPayload) {
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto stubPath = buildDir / L"DualPackRuntime.exe";
    auto rep = dp::PeAnalyzer::analyzeFile(stubPath);
    DP_ASSERT(rep.isValidPe);
    DP_ASSERT(rep.isPe32Plus);
    DP_ASSERT(rep.architecture == "x64");
    DP_ASSERT(!rep.sections.empty());
    DP_ASSERT(!rep.imports.empty());

    // Invalid PE rejected
    const uint8_t garbage[] = {0x00, 0x01, 0x02, 0x03};
    auto badRep = dp::PeAnalyzer::analyzeBuffer(garbage, sizeof(garbage));
    DP_ASSERT(!badRep.isValidPe);
}

DP_TEST(Pe_StaticCrtRuntimeHasNoDynamicMsvcDlls) {
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto stubPath = buildDir / L"DualPackRuntime.exe";
    auto rep = dp::PeAnalyzer::analyzeFile(stubPath);
    DP_ASSERT(rep.isValidPe);
    DP_ASSERT(rep.debugPdbPath.empty());

    for (const auto& imp : rep.imports) {
        std::string lower = imp.dllName;
        for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        DP_ASSERT(lower.find("vcruntime140") == std::string::npos);
        DP_ASSERT(lower.find("msvcp140") == std::string::npos);
        DP_ASSERT(lower.find("ucrtbase") == std::string::npos);
        DP_ASSERT(lower.find("api-ms-win-crt") == std::string::npos);
    }
}

DP_TEST(Pe_WriteAndReadCustomDpvmSection) {
    auto buildDir = std::filesystem::path(dp::utf8ToWide(DUALPACK_BUILD_DIR));
    auto stubPath = buildDir / L"DualPackRuntime.exe";
    auto tempExe = std::filesystem::temp_directory_path() / L"dp_test_sec.exe";
    std::filesystem::copy_file(stubPath, tempExe, std::filesystem::copy_options::overwrite_existing);

    std::vector<uint8_t> data = {'D', 'P', 'K', 'G', 1, 2, 3, 4, 5, 6, 7, 8};
    DP_ASSERT(dp::PeSectionBuilder::writeCustomSection(tempExe, ".dpvm", data).ok);

    auto rep = dp::PeAnalyzer::analyzeFile(tempExe);
    DP_ASSERT(rep.isValidPe && rep.hasCustomVmSection && rep.checkSumMatches);

    auto readBack = dp::PeSectionBuilder::readCustomSection(tempExe, ".dpvm");
    DP_ASSERT(readBack.ok && readBack.value == data);

    std::filesystem::remove(tempExe);
}
