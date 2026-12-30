#include "tests/TestHarness.hpp"
#include "core/Paths.hpp"
#include "logging/Logger.hpp"

#include <chrono>
#include <iostream>

int main() {
    dp::Logger::instance().init(dp::getAppDataDirectory() / L"test_logs");

    int passed = 0;
    int failed = 0;
    const auto& tests = dptest::registry();
    std::cout << "Running " << tests.size() << " DualPack tests...\n";

    for (const auto& tc : tests) {
        auto t0 = std::chrono::steady_clock::now();
        try {
            tc.fn();
            auto ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            std::cout << "  [PASS] " << tc.name << " (" << ms << " ms)\n";
            ++passed;
        } catch (const std::exception& ex) {
            std::cout << "  [FAIL] " << tc.name << " -> " << ex.what() << "\n";
            ++failed;
        } catch (...) {
            std::cout << "  [FAIL] " << tc.name << " -> unknown exception\n";
            ++failed;
        }
    }

    std::cout << "\nSummary: " << passed << " passed, " << failed << " failed.\n";
    return failed == 0 ? 0 : 1;
}
