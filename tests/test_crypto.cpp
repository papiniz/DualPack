#include "tests/TestHarness.hpp"
#include "core/SecureBuffer.hpp"
#include "crypto/CryptoEngine.hpp"
#include "crypto/KeyManager.hpp"

#include <cstring>

DP_TEST(Crypto_SelfTestsAndUniqueKeys) {
    DP_ASSERT(dp::CryptoEngine::runSelfTests().ok);

    dp::KeyManager km1, km2;
    DP_ASSERT(km1.generateAndSeal(dp::KeyProtectionMode::StandardEnvelope).ok);
    DP_ASSERT(km2.generateAndSeal(dp::KeyProtectionMode::StandardEnvelope).ok);

    auto k1 = km1.derivePayloadKey(0);
    auto k2 = km2.derivePayloadKey(0);
    auto k1b = km1.derivePayloadKey(1);
    DP_ASSERT(k1.ok && k2.ok && k1b.ok);
    DP_ASSERT(std::memcmp(k1.value.data(), k2.value.data(), 32) != 0);
    DP_ASSERT(std::memcmp(k1.value.data(), k1b.value.data(), 32) != 0);
}

DP_TEST(Crypto_AesGcmTamperAndEnvelopeModes) {
    std::array<uint8_t, 32> key{};
    DP_ASSERT(dp::CryptoEngine::randomBytes(key.data(), key.size()).ok);

    const uint8_t pt[] = "SensitivePayloadHeader123456";
    const uint8_t aad[] = "DualPack-AAD";
    auto e1 = dp::CryptoEngine::aes256GcmEncrypt(key.data(), key.size(), pt, sizeof(pt), aad, sizeof(aad));
    auto e2 = dp::CryptoEngine::aes256GcmEncrypt(key.data(), key.size(), pt, sizeof(pt), aad, sizeof(aad));
    DP_ASSERT(e1.ok && e2.ok);
    DP_ASSERT(std::memcmp(e1.value.nonce.data(), e2.value.nonce.data(), 12) != 0);

    // Tampered ciphertext rejected
    auto badCt = e1.value.ciphertext;
    badCt[0] ^= 0x01;
    DP_ASSERT(!dp::CryptoEngine::aes256GcmDecrypt(key.data(), key.size(), badCt.data(), badCt.size(), e1.value.nonce, e1.value.tag, aad, sizeof(aad)).ok);

    // Tampered tag rejected
    auto badTag = e1.value.tag;
    badTag[5] ^= 0x80;
    DP_ASSERT(!dp::CryptoEngine::aes256GcmDecrypt(key.data(), key.size(), e1.value.ciphertext.data(), e1.value.ciphertext.size(), e1.value.nonce, badTag, aad, sizeof(aad)).ok);

    // Passphrase envelope roundtrip + wrong passphrase rejection
    dp::KeyManager km;
    DP_ASSERT(km.generateAndSeal(dp::KeyProtectionMode::Passphrase, "CorrectHorseBattery").ok);
    auto ser = km.envelope().serialize();
    auto envExp = dp::KeyEnvelope::deserialize(ser.data(), ser.size());
    DP_ASSERT(envExp.ok);

    dp::KeyManager kmWrong, kmOk;
    DP_ASSERT(!kmWrong.unseal(envExp.value, "WrongPassphrase").ok);
    DP_ASSERT(kmOk.unseal(envExp.value, "CorrectHorseBattery").ok);

    // DPAPI User mode roundtrip
    dp::KeyManager kmDpapi, kmDpapiOut;
    DP_ASSERT(kmDpapi.generateAndSeal(dp::KeyProtectionMode::DpapiUser).ok);
    DP_ASSERT(kmDpapiOut.unseal(kmDpapi.envelope()).ok);
}

DP_TEST(Crypto_SecureBufferClearsOnRelease) {
    dp::SecureBuffer sb(64);
    DP_ASSERT(!sb.empty() && sb.size() == 64);
    std::memset(sb.data(), 0xA5, 64);
    sb.clear();
    DP_ASSERT(sb.empty() && sb.data() == nullptr && sb.size() == 0);
}
