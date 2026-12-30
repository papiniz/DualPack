#pragma once

#include "core/Result.hpp"
#include <map>
#include <set>
#include <string>
#include <vector>

namespace dp {

enum class PlaceholderEscapeMode : uint8_t {
    None = 0,
    JsonString = 1,
    Markdown = 2
};

class PlaceholderEngine {
public:
    // Returns the complete catalog of supported placeholder names (42+ variables).
    static const std::set<std::string>& supportedPlaceholders();

    // Validates that every `{token}` in `tmpl` is a known supported placeholder.
    // Returns Fail listing any unknown placeholders.
    static Result validateTemplate(const std::string& tmpl);

    // Populates live system/time/timezone defaults into a context map.
    static std::map<std::string, std::string> buildDefaultContext();

    // Renders `tmpl` using `values`, applying escaping and empty-value fallback ("N/A").
    // Rejects unknown placeholders when `strictValidation` is true.
    static Expected<std::string> render(
        const std::string& tmpl,
        const std::map<std::string, std::string>& values,
        PlaceholderEscapeMode escapeMode = PlaceholderEscapeMode::None,
        bool strictValidation = true,
        const std::string& emptyFallback = "N/A");

    // Built-in standard templates for Startup, Integrity Violation, and Launch Failure.
    static std::string builtinTemplate(const std::string& kind);
};

} // namespace dp
