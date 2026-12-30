#include "crypto/CryptoEngine.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cmath>
#include <cstring>

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

namespace dp {

Sha256Stream::Sha256Stream() = default;

Sha256Stream::~Sha256Stream() {
    if (hash_) {
        BCryptDestroyHash(static_cast<BCRYPT_HASH_HANDLE>(hash_));
        hash_ = nullptr;
    }
    if (alg_) {
        BCryptCloseAlgorithmProvider(static_cast<BCRYPT_ALG_HANDLE>(alg_), 0);
        alg_ = nullptr;
    }
}

bool Sha256Stream::init() {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        return false;
    }
    alg_ = hAlg;

    DWORD objSize = 0;
    DWORD cbData = 0;
    if (!NT_SUCCESS(BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objSize), sizeof(objSize), &cbData, 0))) {
        return false;
    }
    obj_.resize(objSize);

    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (!NT_SUCCESS(BCryptCreateHash(hAlg, &hHash, obj_.data(), objSize, nullptr, 0, 0))) {
        return false;
    }
    hash_ = hHash;
    initialized_ = true;
    return true;
}

bool Sha256Stream::update(const uint8_t* data, size_t size) {
    if (!initialized_) return false;
    if (size == 0) return true;
    return NT_SUCCESS(BCryptHashData(
        static_cast<BCRYPT_HASH_HANDLE>(hash_),
        const_cast<PUCHAR>(data),
        static_cast<ULONG>(size),
        0));
}

Expected<Sha256Digest> Sha256Stream::finalize() {
    if (!initialized_) return Expected<Sha256Digest>::Fail("Sha256Stream not initialized");
    Sha256Digest digest{};
    if (!NT_SUCCESS(BCryptFinishHash(
            static_cast<BCRYPT_HASH_HANDLE>(hash_),
            digest.data(),
            static_cast<ULONG>(digest.size()),
            0))) {
        return Expected<Sha256Digest>::Fail("BCryptFinishHash failed");
    }
    initialized_ = false;
    return Expected<Sha256Digest>::Ok(digest);
}

Result CryptoEngine::randomBytes(uint8_t* dst, size_t size) {
    if (size == 0) return Result::Ok();
    NTSTATUS st = BCryptGenRandom(nullptr, dst, static_cast<ULONG>(size), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!NT_SUCCESS(st)) {
        return Result::Fail("BCryptGenRandom failed", static_cast<int>(st));
    }
    return Result::Ok();
}

Expected<Sha256Digest> CryptoEngine::sha256(const uint8_t* data, size_t size) {
    Sha256Stream stream;
    if (!stream.init()) return Expected<Sha256Digest>::Fail("SHA-256 init failed");
    if (!stream.update(data, size)) return Expected<Sha256Digest>::Fail("SHA-256 update failed");
    return stream.finalize();
}

namespace {

template <size_t N>
Expected<std::array<uint8_t, N>> cngHashBuffer(const wchar_t* algId, const uint8_t* data, size_t size) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, algId, nullptr, 0))) {
        return Expected<std::array<uint8_t, N>>::Fail("CNG hash provider open failed");
    }
    DWORD objSize = 0, cbData = 0;
    if (!NT_SUCCESS(BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objSize), sizeof(objSize), &cbData, 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return Expected<std::array<uint8_t, N>>::Fail("CNG hash object size failed");
    }
    std::vector<uint8_t> obj(objSize);
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (!NT_SUCCESS(BCryptCreateHash(hAlg, &hHash, obj.data(), objSize, nullptr, 0, 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return Expected<std::array<uint8_t, N>>::Fail("CNG hash create failed");
    }
    bool ok = (size == 0) || NT_SUCCESS(BCryptHashData(hHash, const_cast<PUCHAR>(data), static_cast<ULONG>(size), 0));
    std::array<uint8_t, N> out{};
    if (ok) {
        ok = NT_SUCCESS(BCryptFinishHash(hHash, out.data(), static_cast<ULONG>(N), 0));
    }
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    if (!ok) return Expected<std::array<uint8_t, N>>::Fail("CNG hash compute failed");
    return Expected<std::array<uint8_t, N>>::Ok(out);
}

} // namespace

Expected<Sha384Digest> CryptoEngine::sha384(const uint8_t* data, size_t size) {
    return cngHashBuffer<kSha384Size>(BCRYPT_SHA384_ALGORITHM, data, size);
}

Expected<Sha512Digest> CryptoEngine::sha512(const uint8_t* data, size_t size) {
    return cngHashBuffer<kSha512Size>(BCRYPT_SHA512_ALGORITHM, data, size);
}

Expected<Sha256Digest> CryptoEngine::sha256File(const std::filesystem::path& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return Expected<Sha256Digest>::Fail("Cannot open file for SHA-256: " + wideToUtf8(path.wstring()));
    }
    Sha256Stream stream;
    if (!stream.init()) {
        CloseHandle(h);
        return Expected<Sha256Digest>::Fail("SHA-256 init failed");
    }
    std::vector<uint8_t> buf(1024 * 1024);
    DWORD readBytes = 0;
    while (ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &readBytes, nullptr) && readBytes > 0) {
        if (!stream.update(buf.data(), readBytes)) {
            CloseHandle(h);
            return Expected<Sha256Digest>::Fail("SHA-256 stream update failed");
        }
    }
    DWORD err = GetLastError();
    CloseHandle(h);
    if (err != ERROR_SUCCESS && err != ERROR_HANDLE_EOF) {
        return Expected<Sha256Digest>::Fail("File read error during SHA-256");
    }
    return stream.finalize();
}

std::string CryptoEngine::toHex(const uint8_t* data, size_t size) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (size_t i = 0; i < size; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0xF]);
        out.push_back(kHex[data[i] & 0xF]);
    }
    return out;
}

Expected<std::vector<uint8_t>> CryptoEngine::fromHex(const std::string& hex) {
    if (hex.size() % 2 != 0) return Expected<std::vector<uint8_t>>::Fail("Odd hex length");
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::vector<uint8_t> out(hex.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        int hi = nibble(hex[i * 2]);
        int lo = nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return Expected<std::vector<uint8_t>>::Fail("Invalid hex character");
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return Expected<std::vector<uint8_t>>::Ok(std::move(out));
}

Expected<std::array<uint8_t, 32>> CryptoEngine::hmacSha256(
    const uint8_t* key, size_t keySize,
    const uint8_t* data, size_t dataSize) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG))) {
        return Expected<std::array<uint8_t, 32>>::Fail("HMAC-SHA256 open provider failed");
    }

    DWORD objSize = 0, cbData = 0;
    if (!NT_SUCCESS(BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objSize), sizeof(objSize), &cbData, 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return Expected<std::array<uint8_t, 32>>::Fail("HMAC get object length failed");
    }

    std::vector<uint8_t> obj(objSize);
    BCRYPT_HASH_HANDLE hHash = nullptr;
    NTSTATUS st = BCryptCreateHash(hAlg, &hHash, obj.data(), objSize, const_cast<PUCHAR>(key), static_cast<ULONG>(keySize), 0);
    if (!NT_SUCCESS(st)) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return Expected<std::array<uint8_t, 32>>::Fail("HMAC create hash failed");
    }

    if (dataSize > 0) {
        st = BCryptHashData(hHash, const_cast<PUCHAR>(data), static_cast<ULONG>(dataSize), 0);
    }
    std::array<uint8_t, 32> mac{};
    if (NT_SUCCESS(st)) {
        st = BCryptFinishHash(hHash, mac.data(), static_cast<ULONG>(mac.size()), 0);
    }
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    if (!NT_SUCCESS(st)) {
        return Expected<std::array<uint8_t, 32>>::Fail("HMAC compute failed");
    }
    return Expected<std::array<uint8_t, 32>>::Ok(mac);
}

Expected<SecureBuffer> CryptoEngine::pbkdf2Sha256(
    const uint8_t* password, size_t passwordLen,
    const uint8_t* salt, size_t saltLen,
    uint32_t iterations, size_t outLen) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG))) {
        return Expected<SecureBuffer>::Fail("PBKDF2 open provider failed");
    }
    SecureBuffer out(outLen);
    NTSTATUS st = BCryptDeriveKeyPBKDF2(
        hAlg,
        const_cast<PUCHAR>(password), static_cast<ULONG>(passwordLen),
        const_cast<PUCHAR>(salt), static_cast<ULONG>(saltLen),
        static_cast<ULONGLONG>(iterations),
        out.data(), static_cast<ULONG>(outLen),
        0);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    if (!NT_SUCCESS(st)) {
        return Expected<SecureBuffer>::Fail("BCryptDeriveKeyPBKDF2 failed");
    }
    return Expected<SecureBuffer>::Ok(std::move(out));
}

Expected<SecureBuffer> CryptoEngine::hkdfSha256(
    const uint8_t* ikm, size_t ikmLen,
    const uint8_t* salt, size_t saltLen,
    const uint8_t* info, size_t infoLen,
    size_t outLen) {
    if (outLen == 0 || outLen > 255 * 32) {
        return Expected<SecureBuffer>::Fail("Invalid HKDF output length");
    }
    std::array<uint8_t, 32> zeroSalt{};
    const uint8_t* actualSalt = (salt && saltLen > 0) ? salt : zeroSalt.data();
    size_t actualSaltLen = (salt && saltLen > 0) ? saltLen : zeroSalt.size();

    auto prk = hmacSha256(actualSalt, actualSaltLen, ikm, ikmLen);
    if (!prk) return Expected<SecureBuffer>::Fail(prk.error);

    SecureBuffer okm(outLen);
    std::vector<uint8_t> tPrev;
    size_t offset = 0;
    uint8_t counter = 1;
    while (offset < outLen) {
        std::vector<uint8_t> input;
        input.reserve(tPrev.size() + infoLen + 1);
        input.insert(input.end(), tPrev.begin(), tPrev.end());
        if (info && infoLen > 0) {
            input.insert(input.end(), info, info + infoLen);
        }
        input.push_back(counter++);
        auto step = hmacSha256(prk.value.data(), prk.value.size(), input.data(), input.size());
        secureZeroVector(input);
        if (!step) return Expected<SecureBuffer>::Fail(step.error);

        tPrev.assign(step.value.begin(), step.value.end());
        size_t toCopy = std::min<size_t>(tPrev.size(), outLen - offset);
        std::memcpy(okm.data() + offset, tPrev.data(), toCopy);
        offset += toCopy;
    }
    secureZeroVector(tPrev);
    SecureZeroMemory(prk.value.data(), prk.value.size());
    return Expected<SecureBuffer>::Ok(std::move(okm));
}

Expected<AesGcmResult> CryptoEngine::aes256GcmEncrypt(
    const uint8_t* key, size_t keyLen,
    const uint8_t* plaintext, size_t plaintextLen,
    const uint8_t* aad, size_t aadLen,
    const std::array<uint8_t, kGcmNonceSize>* explicitNonce) {
    if (keyLen != kAes256KeySize) {
        return Expected<AesGcmResult>::Fail("AES-256-GCM requires a 32-byte key");
    }

    AesGcmResult out;
    if (explicitNonce) {
        out.nonce = *explicitNonce;
    } else {
        auto rng = randomBytes(out.nonce.data(), out.nonce.size());
        if (!rng) return Expected<AesGcmResult>::Fail(rng.message);
    }

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0))) {
        return Expected<AesGcmResult>::Fail("AES provider open failed");
    }

    NTSTATUS st = BCryptSetProperty(
        hAlg, BCRYPT_CHAINING_MODE,
        reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
        static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_GCM)), 0);
    if (!NT_SUCCESS(st)) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return Expected<AesGcmResult>::Fail("Failed to set AES-GCM chaining mode");
    }

    DWORD keyObjSize = 0, cbData = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&keyObjSize), sizeof(keyObjSize), &cbData, 0);
    SecureBuffer keyObj(keyObjSize);

    BCRYPT_KEY_HANDLE hKey = nullptr;
    st = BCryptGenerateSymmetricKey(hAlg, &hKey, keyObj.data(), keyObjSize, const_cast<PUCHAR>(key), static_cast<ULONG>(keyLen), 0);
    if (!NT_SUCCESS(st)) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return Expected<AesGcmResult>::Fail("BCryptGenerateSymmetricKey failed");
    }

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = out.nonce.data();
    authInfo.cbNonce = static_cast<ULONG>(out.nonce.size());
    authInfo.pbAuthData = const_cast<PUCHAR>(aad);
    authInfo.cbAuthData = static_cast<ULONG>(aadLen);
    authInfo.pbTag = out.tag.data();
    authInfo.cbTag = static_cast<ULONG>(out.tag.size());

    out.ciphertext.resize(plaintextLen);
    ULONG bytesWritten = 0;
    st = BCryptEncrypt(
        hKey,
        const_cast<PUCHAR>(plaintext), static_cast<ULONG>(plaintextLen),
        &authInfo,
        nullptr, 0,
        out.ciphertext.data(), static_cast<ULONG>(out.ciphertext.size()),
        &bytesWritten, 0);

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    if (!NT_SUCCESS(st)) {
        return Expected<AesGcmResult>::Fail("BCryptEncrypt (AES-256-GCM) failed");
    }
    out.ciphertext.resize(bytesWritten);
    return Expected<AesGcmResult>::Ok(std::move(out));
}

Expected<SecureBuffer> CryptoEngine::aes256GcmDecrypt(
    const uint8_t* key, size_t keyLen,
    const uint8_t* ciphertext, size_t ciphertextLen,
    const std::array<uint8_t, kGcmNonceSize>& nonce,
    const std::array<uint8_t, kGcmTagSize>& tag,
    const uint8_t* aad, size_t aadLen) {
    if (keyLen != kAes256KeySize) {
        return Expected<SecureBuffer>::Fail("AES-256-GCM requires a 32-byte key");
    }

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0))) {
        return Expected<SecureBuffer>::Fail("AES provider open failed");
    }

    NTSTATUS st = BCryptSetProperty(
        hAlg, BCRYPT_CHAINING_MODE,
        reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
        static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_GCM)), 0);
    if (!NT_SUCCESS(st)) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return Expected<SecureBuffer>::Fail("Failed to set AES-GCM chaining mode");
    }

    DWORD keyObjSize = 0, cbData = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&keyObjSize), sizeof(keyObjSize), &cbData, 0);
    SecureBuffer keyObj(keyObjSize);

    BCRYPT_KEY_HANDLE hKey = nullptr;
    st = BCryptGenerateSymmetricKey(hAlg, &hKey, keyObj.data(), keyObjSize, const_cast<PUCHAR>(key), static_cast<ULONG>(keyLen), 0);
    if (!NT_SUCCESS(st)) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return Expected<SecureBuffer>::Fail("BCryptGenerateSymmetricKey failed");
    }

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = const_cast<PUCHAR>(nonce.data());
    authInfo.cbNonce = static_cast<ULONG>(nonce.size());
    authInfo.pbAuthData = const_cast<PUCHAR>(aad);
    authInfo.cbAuthData = static_cast<ULONG>(aadLen);
    authInfo.pbTag = const_cast<PUCHAR>(tag.data());
    authInfo.cbTag = static_cast<ULONG>(tag.size());

    SecureBuffer plaintext(ciphertextLen);
    ULONG bytesWritten = 0;
    st = BCryptDecrypt(
        hKey,
        const_cast<PUCHAR>(ciphertext), static_cast<ULONG>(ciphertextLen),
        &authInfo,
        nullptr, 0,
        plaintext.data(), static_cast<ULONG>(plaintext.size()),
        &bytesWritten, 0);

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    if (!NT_SUCCESS(st)) {
        return Expected<SecureBuffer>::Fail("AES-256-GCM authentication or decryption failed");
    }
    return Expected<SecureBuffer>::Ok(std::move(plaintext));
}

bool CryptoEngine::constantTimeEqual(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

double CryptoEngine::computeShannonEntropy(const uint8_t* data, size_t size) {
    if (!data || size == 0) return 0.0;
    std::array<size_t, 256> counts{};
    for (size_t i = 0; i < size; ++i) {
        counts[data[i]]++;
    }
    double entropy = 0.0;
    double dSize = static_cast<double>(size);
    for (size_t c : counts) {
        if (c == 0) continue;
        double p = static_cast<double>(c) / dSize;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

Result CryptoEngine::runSelfTests() {
    // 1. NIST SHA-256("abc")
    const uint8_t abc[] = {'a', 'b', 'c'};
    auto h = sha256(abc, 3);
    if (!h) return Result::Fail("Self-test SHA-256 failed: " + h.error);
    if (toHex(h.value.data(), h.value.size()) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") {
        return Result::Fail("Self-test SHA-256 KAT mismatch");
    }

    // 2. AES-256-GCM roundtrip + tamper rejection
    std::array<uint8_t, 32> key{};
    if (!randomBytes(key.data(), key.size())) return Result::Fail("Self-test RNG failed");
    const uint8_t msg[] = "DualPack-CNG-SelfTest";
    const uint8_t aad[] = "AAD-v1";
    auto enc = aes256GcmEncrypt(key.data(), key.size(), msg, sizeof(msg), aad, sizeof(aad));
    if (!enc) return Result::Fail("Self-test AES-GCM encrypt failed");

    auto dec = aes256GcmDecrypt(key.data(), key.size(), enc.value.ciphertext.data(), enc.value.ciphertext.size(),
                                enc.value.nonce, enc.value.tag, aad, sizeof(aad));
    if (!dec || dec.value.size() != sizeof(msg) || std::memcmp(dec.value.data(), msg, sizeof(msg)) != 0) {
        return Result::Fail("Self-test AES-GCM decrypt mismatch");
    }

    auto badTag = enc.value.tag;
    badTag[0] ^= 0xFF;
    auto tampered = aes256GcmDecrypt(key.data(), key.size(), enc.value.ciphertext.data(), enc.value.ciphertext.size(),
                                     enc.value.nonce, badTag, aad, sizeof(aad));
    if (tampered.ok) {
        return Result::Fail("Self-test AES-GCM failed to reject tampered tag");
    }

    SecureZeroMemory(key.data(), key.size());
    return Result::Ok();
}

} // namespace dp
