#pragma once

#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace dptest {

struct TestCase {
    std::string name;
    void (*fn)();
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> r;
    return r;
}

inline int registerTest(const char* name, void (*fn)()) {
    registry().push_back({name, fn});
    return 0;
}

#define DP_TEST(name) \
    static void test_fn_##name(); \
    static int test_reg_##name = ::dptest::registerTest(#name, &test_fn_##name); \
    static void test_fn_##name()

#define DP_ASSERT(cond) \
    do { \
        if (!(cond)) { \
            throw std::runtime_error(std::string("Assertion failed: ") + #cond + " at " + __FILE__ + ":" + std::to_string(__LINE__)); \
        } \
    } while (false)

} // namespace dptest
