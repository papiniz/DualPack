#pragma once

#include <cstdint>
#include <string>

namespace dp {

struct Result {
    bool ok = true;
    int code = 0;
    std::string message;

    static Result Ok() { return {true, 0, {}}; }
    static Result Fail(std::string msg, int errCode = -1) {
        return {false, errCode, std::move(msg)};
    }
    explicit operator bool() const noexcept { return ok; }
};

template <typename T>
struct Expected {
    bool ok = false;
    T value{};
    std::string error;

    static Expected<T> Ok(T val) {
        Expected<T> e;
        e.ok = true;
        e.value = std::move(val);
        return e;
    }
    static Expected<T> Fail(std::string err) {
        Expected<T> e;
        e.ok = false;
        e.error = std::move(err);
        return e;
    }
    explicit operator bool() const noexcept { return ok; }
};

} // namespace dp
