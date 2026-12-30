#pragma once

#include "core/Result.hpp"
#include "core/SecureBuffer.hpp"
#include <array>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace dp {

inline constexpr size_t kSha256Size = 32;
inline constexpr size_t kSha384Size = 48;
inline constexpr size_t kSha512Size = 64;
inline constexpr size_t kAes256KeySize = 32;
inline constexpr size_t kGcmNonceSize = 12;
inline constexpr size_t kGcmTagSize = 16;

using Sha256Digest = std::array<uint8_t, kSha256Size>;
using Sha384Digest = std::array<uint8_t, kSha384Size>;
using Sha512Digest = std::array<uint8_t, kSha512Size>;

struct AesGcmResult {
    std::vector<uint8_t> ciphertext;
    std::array<uint8_t, kGcmNonceSize> nonce{};
    std::array<uint8_t, kGcmTagSize> tag{};
};

class Sha256Stream {
public:
    Sha256Stream();
    ~Sha256Stream();
    Sha256Stream(const Sha256Stream&) = delete;
    Sha256Stream& operator=(const Sha256Stream&) = delete;

    bool init();
    bool update(const uint8_t* data, size_t size);
    Expected<Sha256Digest> finalize();

private:
    void* alg_ = nullptr;
    void* hash_ = nullptr;
    std::vector<uint8_t> obj_;
    bool initialized_ = false;
};

class CryptoEngine {
public:
    static Result randomBytes(uint8_t* dst, size_t size);

    static Expected<Sha256Digest> sha256(const uint8_t* data, size_t size);
    static Expected<Sha256Digest> sha256File(const std::filesystem::path& path);
    static Expected<Sha384Digest> sha384(const uint8_t* data, size_t size);
    static Expected<Sha512Digest> sha512(const uint8_t* data, size_t size);

    static std::string toHex(const uint8_t* data, size_t size);
    static Expected<std::vector<uint8_t>> fromHex(const std::string& hex);

    static Expected<std::array<uint8_t, 32>> hmacSha256(
        const uint8_t* key, size_t keySize,
        const uint8_t* data, size_t dataSize);

    static Expected<SecureBuffer> pbkdf2Sha256(
        const uint8_t* password, size_t passwordLen,
        const uint8_t* salt, size_t saltLen,
        uint32_t iterations, size_t outLen);

    static Expected<SecureBuffer> hkdfSha256(
        const uint8_t* ikm, size_t ikmLen,
        const uint8_t* salt, size_t saltLen,
        const uint8_t* info, size_t infoLen,
        size_t outLen);

    static Expected<AesGcmResult> aes256GcmEncrypt(
        const uint8_t* key, size_t keyLen,
        const uint8_t* plaintext, size_t plaintextLen,
        const uint8_t* aad = nullptr, size_t aadLen = 0,
        const std::array<uint8_t, kGcmNonceSize>* explicitNonce = nullptr);

    static Expected<SecureBuffer> aes256GcmDecrypt(
        const uint8_t* key, size_t keyLen,
        const uint8_t* ciphertext, size_t ciphertextLen,
        const std::array<uint8_t, kGcmNonceSize>& nonce,
        const std::array<uint8_t, kGcmTagSize>& tag,
        const uint8_t* aad = nullptr, size_t aadLen = 0);

    static bool constantTimeEqual(const uint8_t* a, const uint8_t* b, size_t len);
    static double computeShannonEntropy(const uint8_t* data, size_t size);

    // Executes CNG self-tests (SHA-256 NIST vector, AES-256-GCM encrypt/decrypt + tamper reject).
    static Result runSelfTests();
};

} // namespace dp
