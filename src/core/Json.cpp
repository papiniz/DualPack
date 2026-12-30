#include "core/Json.hpp"

#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>

namespace dp {

namespace {

void appendEscaped(std::string& out, const std::string& s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

class Parser {
public:
    explicit Parser(const std::string& s) : s_(s) {}

    Expected<Json> parseRoot() {
        skipWs();
        auto res = parseValue();
        if (!res) return res;
        skipWs();
        if (pos_ != s_.size()) {
            return Expected<Json>::Fail("Trailing characters after JSON root");
        }
        return res;
    }

private:
    const std::string& s_;
    size_t pos_ = 0;

    void skipWs() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) {
            ++pos_;
        }
    }

    Expected<Json> parseValue() {
        skipWs();
        if (pos_ >= s_.size()) return Expected<Json>::Fail("Unexpected end of JSON");
        char c = s_[pos_];
        if (c == 'n') return parseLiteral("null", Json(nullptr));
        if (c == 't') return parseLiteral("true", Json(true));
        if (c == 'f') return parseLiteral("false", Json(false));
        if (c == '"') return parseStringValue();
        if (c == '[') return parseArray();
        if (c == '{') return parseObject();
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) return parseNumber();
        return Expected<Json>::Fail("Unexpected token in JSON");
    }

    Expected<Json> parseLiteral(const char* lit, Json val) {
        size_t len = std::strlen(lit);
        if (s_.compare(pos_, len, lit) != 0) {
            return Expected<Json>::Fail(std::string("Invalid literal, expected ") + lit);
        }
        pos_ += len;
        return Expected<Json>::Ok(std::move(val));
    }

    static void appendUtf8(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    Expected<std::string> parseStringRaw() {
        if (pos_ >= s_.size() || s_[pos_] != '"') {
            return Expected<std::string>::Fail("Expected '\"'");
        }
        ++pos_;
        std::string out;
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return Expected<std::string>::Ok(std::move(out));
            if (c == '\\') {
                if (pos_ >= s_.size()) return Expected<std::string>::Fail("Unterminated escape");
                char e = s_[pos_++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        if (pos_ + 4 > s_.size()) return Expected<std::string>::Fail("Invalid \\u escape");
                        uint32_t cp = 0;
                        for (int i = 0; i < 4; ++i) {
                            char h = s_[pos_++];
                            cp <<= 4;
                            if (h >= '0' && h <= '9') cp |= (h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= (h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') cp |= (h - 'A' + 10);
                            else return Expected<std::string>::Fail("Invalid hex in \\u escape");
                        }
                        if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 6 <= s_.size() && s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                            pos_ += 2;
                            uint32_t low = 0;
                            for (int i = 0; i < 4; ++i) {
                                char h = s_[pos_++];
                                low <<= 4;
                                if (h >= '0' && h <= '9') low |= (h - '0');
                                else if (h >= 'a' && h <= 'f') low |= (h - 'a' + 10);
                                else if (h >= 'A' && h <= 'F') low |= (h - 'A' + 10);
                                else return Expected<std::string>::Fail("Invalid surrogate hex");
                            }
                            if (low >= 0xDC00 && low <= 0xDFFF) {
                                cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                            }
                        }
                        appendUtf8(out, cp);
                        break;
                    }
                    default:
                        return Expected<std::string>::Fail("Unknown JSON escape");
                }
            } else {
                out.push_back(c);
            }
        }
        return Expected<std::string>::Fail("Unterminated string");
    }

    Expected<Json> parseStringValue() {
        auto s = parseStringRaw();
        if (!s) return Expected<Json>::Fail(s.error);
        return Expected<Json>::Ok(Json(std::move(s.value)));
    }

    Expected<Json> parseNumber() {
        size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            return Expected<Json>::Fail("Invalid number");
        }
        if (s_[pos_] == '0') {
            ++pos_;
        } else {
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        bool isFloat = false;
        if (pos_ < s_.size() && s_[pos_] == '.') {
            isFloat = true;
            ++pos_;
            if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
                return Expected<Json>::Fail("Invalid fraction");
            }
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            isFloat = true;
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
                return Expected<Json>::Fail("Invalid exponent");
            }
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        std::string sub = s_.substr(start, pos_ - start);
        if (isFloat) {
            char* endPtr = nullptr;
            double d = std::strtod(sub.c_str(), &endPtr);
            if (!std::isfinite(d)) return Expected<Json>::Fail("Non-finite double");
            return Expected<Json>::Ok(Json(d));
        }
        char* endPtr = nullptr;
        int64_t val = std::strtoll(sub.c_str(), &endPtr, 10);
        return Expected<Json>::Ok(Json(val));
    }

    Expected<Json> parseArray() {
        ++pos_; // '['
        Json::Array arr;
        skipWs();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            return Expected<Json>::Ok(Json(std::move(arr)));
        }
        while (true) {
            auto item = parseValue();
            if (!item) return item;
            arr.push_back(std::move(item.value));
            skipWs();
            if (pos_ >= s_.size()) return Expected<Json>::Fail("Unterminated array");
            if (s_[pos_] == ']') {
                ++pos_;
                return Expected<Json>::Ok(Json(std::move(arr)));
            }
            if (s_[pos_] != ',') return Expected<Json>::Fail("Expected ',' or ']' in array");
            ++pos_;
        }
    }

    Expected<Json> parseObject() {
        ++pos_; // '{'
        Json::Object obj;
        skipWs();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            return Expected<Json>::Ok(Json(std::move(obj)));
        }
        while (true) {
            skipWs();
            auto key = parseStringRaw();
            if (!key) return Expected<Json>::Fail(key.error);
            skipWs();
            if (pos_ >= s_.size() || s_[pos_] != ':') {
                return Expected<Json>::Fail("Expected ':' in object");
            }
            ++pos_;
            auto val = parseValue();
            if (!val) return val;
            obj[std::move(key.value)] = std::move(val.value);
            skipWs();
            if (pos_ >= s_.size()) return Expected<Json>::Fail("Unterminated object");
            if (s_[pos_] == '}') {
                ++pos_;
                return Expected<Json>::Ok(Json(std::move(obj)));
            }
            if (s_[pos_] != ',') return Expected<Json>::Fail("Expected ',' or '}' in object");
            ++pos_;
        }
    }
};

} // namespace

Expected<Json> Json::parse(const std::string& text) {
    Parser p(text);
    return p.parseRoot();
}

std::string Json::dump(int indent) const {
    std::string out;
    dumpImpl(out, indent, 0);
    return out;
}

void Json::dumpImpl(std::string& out, int indent, int depth) const {
    if (isNull()) {
        out += "null";
    } else if (isBool()) {
        out += asBool() ? "true" : "false";
    } else if (isInt()) {
        out += std::to_string(std::get<int64_t>(value_));
    } else if (isDouble()) {
        char buf[64];
        double d = std::get<double>(value_);
        if (!std::isfinite(d)) {
            out += "null";
        } else {
            std::snprintf(buf, sizeof(buf), "%.10g", d);
            out += buf;
        }
    } else if (isString()) {
        appendEscaped(out, std::get<std::string>(value_));
    } else if (isArray()) {
        const auto& arr = std::get<Array>(value_);
        if (arr.empty()) {
            out += "[]";
            return;
        }
        out.push_back('[');
        for (size_t i = 0; i < arr.size(); ++i) {
            if (i > 0) out.push_back(',');
            if (indent >= 0) {
                out.push_back('\n');
                out.append(static_cast<size_t>((depth + 1) * indent), ' ');
            }
            arr[i].dumpImpl(out, indent, depth + 1);
        }
        if (indent >= 0) {
            out.push_back('\n');
            out.append(static_cast<size_t>(depth * indent), ' ');
        }
        out.push_back(']');
    } else if (isObject()) {
        const auto& obj = std::get<Object>(value_);
        if (obj.empty()) {
            out += "{}";
            return;
        }
        out.push_back('{');
        size_t idx = 0;
        for (const auto& [k, v] : obj) {
            if (idx++ > 0) out.push_back(',');
            if (indent >= 0) {
                out.push_back('\n');
                out.append(static_cast<size_t>((depth + 1) * indent), ' ');
            }
            appendEscaped(out, k);
            out += (indent >= 0 ? ": " : ":");
            v.dumpImpl(out, indent, depth + 1);
        }
        if (indent >= 0) {
            out.push_back('\n');
            out.append(static_cast<size_t>(depth * indent), ' ');
        }
        out.push_back('}');
    }
}

} // namespace dp
