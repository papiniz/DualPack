#pragma once

#include "core/Result.hpp"
#include <cstdint>
#include <map>
#include <string>
#include <variant>
#include <vector>

namespace dp {

class Json {
public:
    using Array = std::vector<Json>;
    using Object = std::map<std::string, Json>;
    using Value = std::variant<std::nullptr_t, bool, int64_t, double, std::string, Array, Object>;

    Json() : value_(nullptr) {}
    Json(std::nullptr_t) : value_(nullptr) {}
    Json(bool b) : value_(b) {}
    Json(int i) : value_(static_cast<int64_t>(i)) {}
    Json(int64_t i) : value_(i) {}
    Json(uint64_t u) : value_(static_cast<int64_t>(u)) {}
    Json(double d) : value_(d) {}
    Json(const char* s) : value_(std::string(s ? s : "")) {}
    Json(std::string s) : value_(std::move(s)) {}
    Json(Array a) : value_(std::move(a)) {}
    Json(Object o) : value_(std::move(o)) {}

    static Json array() { return Json(Array{}); }
    static Json object() { return Json(Object{}); }

    bool isNull() const noexcept { return std::holds_alternative<std::nullptr_t>(value_); }
    bool isBool() const noexcept { return std::holds_alternative<bool>(value_); }
    bool isInt() const noexcept { return std::holds_alternative<int64_t>(value_); }
    bool isDouble() const noexcept { return std::holds_alternative<double>(value_); }
    bool isNumber() const noexcept { return isInt() || isDouble(); }
    bool isString() const noexcept { return std::holds_alternative<std::string>(value_); }
    bool isArray() const noexcept { return std::holds_alternative<Array>(value_); }
    bool isObject() const noexcept { return std::holds_alternative<Object>(value_); }

    bool asBool(bool def = false) const noexcept {
        return isBool() ? std::get<bool>(value_) : def;
    }
    int64_t asInt(int64_t def = 0) const noexcept {
        if (isInt()) return std::get<int64_t>(value_);
        if (isDouble()) return static_cast<int64_t>(std::get<double>(value_));
        return def;
    }
    uint64_t asUInt(uint64_t def = 0) const noexcept {
        if (isInt()) return static_cast<uint64_t>(std::get<int64_t>(value_));
        if (isDouble()) return static_cast<uint64_t>(std::get<double>(value_));
        return def;
    }
    double asDouble(double def = 0.0) const noexcept {
        if (isDouble()) return std::get<double>(value_);
        if (isInt()) return static_cast<double>(std::get<int64_t>(value_));
        return def;
    }
    const std::string& asString() const {
        static const std::string kEmpty;
        return isString() ? std::get<std::string>(value_) : kEmpty;
    }
    std::string asStringOr(const std::string& def) const {
        return isString() ? std::get<std::string>(value_) : def;
    }
    const Array& asArray() const {
        static const Array kEmpty;
        return isArray() ? std::get<Array>(value_) : kEmpty;
    }
    Array& asArrayMut() {
        if (!isArray()) value_ = Array{};
        return std::get<Array>(value_);
    }
    const Object& asObject() const {
        static const Object kEmpty;
        return isObject() ? std::get<Object>(value_) : kEmpty;
    }
    Object& asObjectMut() {
        if (!isObject()) value_ = Object{};
        return std::get<Object>(value_);
    }

    bool contains(const std::string& key) const {
        if (!isObject()) return false;
        return asObject().find(key) != asObject().end();
    }

    const Json& operator[](const std::string& key) const {
        static const Json kNull;
        if (!isObject()) return kNull;
        const auto& obj = asObject();
        auto it = obj.find(key);
        return it != obj.end() ? it->second : kNull;
    }

    Json& operator[](const std::string& key) {
        return asObjectMut()[key];
    }

    void push_back(Json item) {
        asArrayMut().push_back(std::move(item));
    }

    std::string dump(int indent = -1) const;
    static Expected<Json> parse(const std::string& text);

private:
    Value value_;
    void dumpImpl(std::string& out, int indent, int depth) const;
};

} // namespace dp
