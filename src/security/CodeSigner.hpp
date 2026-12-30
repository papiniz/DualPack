#pragma once

#include "core/Result.hpp"
#include <filesystem>
#include <string>

namespace dp {

enum class SigningMode {
    None = 0,
    PfxFile = 1,
    SelfSignedDev = 2
};

const char* signingModeName(SigningMode m);
SigningMode signingModeFromName(const std::string& s);

struct CodeSignOptions {
    SigningMode mode = SigningMode::None;
    std::filesystem::path pfxPath;
    std::string pfxPassword;
    std::string selfSignedSubject = "CN=DualPack Local Dev";
    std::string timestampUrl; // Optional RFC 3161 URL, e.g. http://timestamp.digicert.com
};

class CodeSigner {
public:
    // Signs a PE executable in-place using a .pfx file or an ephemeral/generated self-signed code-signing cert.
    static Result signExecutable(const std::filesystem::path& exePath, const CodeSignOptions& opts);

    // Generates a self-signed RSA-2048 SHA-256 code-signing certificate and exports it as a .pfx file.
    static Result createSelfSignedPfx(
        const std::filesystem::path& outPfxPath,
        const std::string& subjectDn,
        const std::string& password);
};

} // namespace dp
