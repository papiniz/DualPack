#include "tests/TestHarness.hpp"
#include "core/Paths.hpp"
#include "crypto/KeyManager.hpp"
#include "packaging/PackageFormat.hpp"

#include <cstring>
#include <filesystem>
#include <vector>

DP_TEST(Packaging_PathTraversalAndDeduplication) {
    DP_ASSERT(!dp::sanitizeFilename(L"..\\evil.exe").ok);
    DP_ASSERT(!dp::sanitizeFilename(L"dir/file.exe").ok);
    DP_ASSERT(!dp::sanitizeFilename(L"CON").ok);
    DP_ASSERT(dp::sanitizeFilename(L"valid_name.exe").ok);

    std::vector<std::wstring> existing = {L"app.exe"};
    DP_ASSERT(dp::deduplicateFilename(L"app.exe", existing) == L"app_2.exe");
}

DP_TEST(Packaging_LargePayloadStreamingAndCorruption) {
    auto tempDir = std::filesystem::temp_directory_path() / L"dp_pkg_test";
    std::filesystem::create_directories(tempDir);

    // 10 MiB benign payload to exercise multi-chunk (4 MiB) streaming compression + encryption
    auto f1 = tempDir / L"large_10mb.bin";
    auto f2 = tempDir / L"small.txt";
    {
        std::vector<uint8_t> big(10 * 1024 * 1024);
        for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<uint8_t>((i * 13 + (i >> 8)) & 0xFF);
        DP_ASSERT(dp::writeFileBytes(f1, big.data(), big.size()).ok);
        const char* s = "hello-dualpack";
        DP_ASSERT(dp::writeFileBytes(f2, reinterpret_cast<const uint8_t*>(s), std::strlen(s)).ok);
    }

    std::vector<dp::PayloadInputSpec> inputs(2);
    inputs[0].sourcePath = f1;
    inputs[0].extension = ".bin";
    inputs[0].payloadType = "custom";
    inputs[1].sourcePath = f2;
    inputs[1].extension = ".txt";
    inputs[1].payloadType = "custom";

    dp::PackageBuildOptions opts;
    opts.compression = dp::CompressionAlgo::Fast;
    opts.buildId = "TEST-LARGE";

    dp::KeyManager buildKm;
    dp::PackageManifest man;
    auto contExp = dp::PackageFormat::buildContainer(inputs, opts, buildKm, man);
    DP_ASSERT(contExp.ok);
    DP_ASSERT(man.payloads[0].chunks.size() == 3); // 4MB + 4MB + 2MB

    dp::KeyManager readKm;
    auto parsedOk = dp::PackageFormat::parseAndVerifyContainer(contExp.value, readKm);
    DP_ASSERT(parsedOk.ok);
    auto ex1 = dp::PackageFormat::extractPayloadToMemory(parsedOk.value, 0, readKm);
    DP_ASSERT(ex1.ok && ex1.value.size() == 10 * 1024 * 1024);

    // Corrupt a byte inside payload 0 chunk 0 and verify extraction rejects it
    auto corrupt = contExp.value;
    size_t p0Off = static_cast<size_t>(parsedOk.value.manifest.payloads[0].chunks[0].offsetInContainer);
    corrupt[p0Off + 8] ^= 0xFF;

    dp::KeyManager badKm;
    auto parsedBad = dp::PackageFormat::parseAndVerifyContainer(corrupt, badKm);
    if (parsedBad.ok) {
        DP_ASSERT(!dp::PackageFormat::extractPayloadToMemory(parsedBad.value, 0, badKm).ok);
    }

    // Tamper plaintext protectionFlags at DPKG header offset 12 -> must fail authentication
    auto tamperedHdr = contExp.value;
    tamperedHdr[12] ^= 0x20;
    dp::KeyManager hdrKm;
    DP_ASSERT(!dp::PackageFormat::parseAndVerifyContainer(tamperedHdr, hdrKm).ok);

    std::filesystem::remove_all(tempDir);
}
