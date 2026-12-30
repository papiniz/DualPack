#include "crypto/KeyManager.hpp"
#include "core/Paths.hpp"

#include <Windows.h>
#include <dpapi.h>
#include <cstring>

namespace dp {

namespace {

constexpr uint32_t kEnvMagic = 0x564E454B; // 'KENV'
constexpr uint16_t kEnvVersion = 1;
constexpr uint32_t kStandardPbkdf2Iters = 60000;
constexpr uint32_t kPassphrasePbkdf2Iters = 150000;

void appendU16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}

void appendU32(std::vector<uint8_t>& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFF));
}

uint16_t readU16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

uint32_t readU32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

Expected<SecureBuffer> reconstructStandardSecret(const KeyEnvelope& env) {
    SecureBuffer secret(32);
    std::memset(secret.data(), 0, 32);
    for (int s = 0; s < 4; ++s) {
        for (size_t i = 0; i < 32; ++i) {
            secret.data()[i] ^= static_cast<uint8_t>(env.secretShares[s][i] ^ env.shareMasks[s][i]);
        }
    }
    return Expected<SecureBuffer>::Ok(std::move(secret));
}

} // namespace

std::vector<uint8_t> KeyEnvelope::serialize() const {
    std::vector<uint8_t> out;
    out.reserve(350 + wrappedDek.size());
    appendU32(out, kEnvMagic);
    appendU16(out, kEnvVersion);
    out.push_back(static_cast<uint8_t>(mode));
    out.push_back(0); // reserved
    out.insert(out.end(), buildSalt.begin(), buildSalt.end());
    out.insert(out.end(), wrapNonce.begin(), wrapNonce.end());
    out.insert(out.end(), wrapTag.begin(), wrapTag.end());
    for (int s = 0; s < 4; ++s) out.insert(out.end(), secretShares[s].begin(), secretShares[s].end());
    for (int s = 0; s < 4; ++s) out.insert(out.end(), shareMasks[s].begin(), shareMasks[s].end());
    appendU32(out, static_cast<uint32_t>(wrappedDek.size()));
    out.insert(out.end(), wrappedDek.begin(), wrappedDek.end());
    return out;
}

Expected<KeyEnvelope> KeyEnvelope::deserialize(const uint8_t* data, size_t size) {
    constexpr size_t kMinSize = 4 + 2 + 2 + 32 + 12 + 16 + (4 * 32) + (4 * 32) + 4;
    if (!data || size < kMinSize) {
        return Expected<KeyEnvelope>::Fail("KeyEnvelope truncated");
    }
    if (readU32(data) != kEnvMagic) {
        return Expected<KeyEnvelope>::Fail("Invalid KeyEnvelope magic");
    }
    if (readU16(data + 4) != kEnvVersion) {
        return Expected<KeyEnvelope>::Fail("Unsupported KeyEnvelope version");
    }
    KeyEnvelope env;
    env.mode = static_cast<KeyProtectionMode>(data[6]);
    size_t pos = 8;
    std::memcpy(env.buildSalt.data(), data + pos, 32); pos += 32;
    std::memcpy(env.wrapNonce.data(), data + pos, 12); pos += 12;
    std::memcpy(env.wrapTag.data(), data + pos, 16); pos += 16;
    for (int s = 0; s < 4; ++s) {
        std::memcpy(env.secretShares[s].data(), data + pos, 32);
        pos += 32;
    }
    for (int s = 0; s < 4; ++s) {
        std::memcpy(env.shareMasks[s].data(), data + pos, 32);
        pos += 32;
    }
    uint32_t wrappedLen = readU32(data + pos);
    pos += 4;
    if (pos + wrappedLen > size || wrappedLen > 65536) {
        return Expected<KeyEnvelope>::Fail("KeyEnvelope wrapped payload size out of bounds");
    }
    env.wrappedDek.assign(data + pos, data + pos + wrappedLen);
    return Expected<KeyEnvelope>::Ok(std::move(env));
}

void KeyManager::clear() noexcept {
    masterDek_.clear();
    SecureZeroMemory(envelope_.buildSalt.data(), envelope_.buildSalt.size());
    for (auto& sh : envelope_.secretShares) SecureZeroMemory(sh.data(), sh.size());
    for (auto& mk : envelope_.shareMasks) SecureZeroMemory(mk.data(), mk.size());
}

Result KeyManager::generateAndSeal(KeyProtectionMode mode, const std::string& passphrase) {
    clear();
    envelope_ = KeyEnvelope{};
    envelope_.mode = mode;

    masterDek_.resize(kAes256KeySize);
    if (!CryptoEngine::randomBytes(masterDek_.data(), masterDek_.size())) {
        return Result::Fail("Failed to generate random DEK");
    }
    if (!CryptoEngine::randomBytes(envelope_.buildSalt.data(), envelope_.buildSalt.size())) {
        clear();
        return Result::Fail("Failed to generate build salt");
    }

    if (mode == KeyProtectionMode::StandardEnvelope) {
        SecureBuffer secret(32);
        if (!CryptoEngine::randomBytes(secret.data(), 32)) {
            clear();
            return Result::Fail("Failed to generate ephemeral wrapping secret");
        }
        // Split secret into 4 random masked shares XOR-summed to secret.
        std::array<uint8_t, 32> accum{};
        for (int s = 0; s < 3; ++s) {
            std::array<uint8_t, 32> plainShare{};
            CryptoEngine::randomBytes(plainShare.data(), 32);
            CryptoEngine::randomBytes(envelope_.shareMasks[s].data(), 32);
            for (size_t i = 0; i < 32; ++i) {
                accum[i] ^= plainShare[i];
                envelope_.secretShares[s][i] = static_cast<uint8_t>(plainShare[i] ^ envelope_.shareMasks[s][i]);
            }
            SecureZeroMemory(plainShare.data(), plainShare.size());
        }
        CryptoEngine::randomBytes(envelope_.shareMasks[3].data(), 32);
        for (size_t i = 0; i < 32; ++i) {
            uint8_t finalShare = static_cast<uint8_t>(secret.data()[i] ^ accum[i]);
            envelope_.secretShares[3][i] = static_cast<uint8_t>(finalShare ^ envelope_.shareMasks[3][i]);
        }
        SecureZeroMemory(accum.data(), accum.size());

        auto kek = CryptoEngine::pbkdf2Sha256(
            secret.data(), secret.size(),
            envelope_.buildSalt.data(), envelope_.buildSalt.size(),
            kStandardPbkdf2Iters, kAes256KeySize);
        secret.clear();
        if (!kek) {
            clear();
            return Result::Fail("Failed to derive KEK: " + kek.error);
        }

        const uint8_t aad[] = "DualPack-KeyWrap-v1";
        auto wrapped = CryptoEngine::aes256GcmEncrypt(
            kek.value.data(), kek.value.size(),
            masterDek_.data(), masterDek_.size(),
            aad, sizeof(aad) - 1);
        kek.value.clear();
        if (!wrapped) {
            clear();
            return Result::Fail("Failed to wrap DEK: " + wrapped.error);
        }
        envelope_.wrapNonce = wrapped.value.nonce;
        envelope_.wrapTag = wrapped.value.tag;
        envelope_.wrappedDek = std::move(wrapped.value.ciphertext);
        return Result::Ok();
    }

    if (mode == KeyProtectionMode::DpapiUser || mode == KeyProtectionMode::DpapiMachine) {
        DATA_BLOB inBlob{};
        inBlob.pbData = masterDek_.data();
        inBlob.cbData = static_cast<DWORD>(masterDek_.size());
        DATA_BLOB entropyBlob{};
        entropyBlob.pbData = envelope_.buildSalt.data();
        entropyBlob.cbData = static_cast<DWORD>(envelope_.buildSalt.size());
        DATA_BLOB outBlob{};

        DWORD flags = CRYPTPROTECT_UI_FORBIDDEN;
        if (mode == KeyProtectionMode::DpapiMachine) flags |= CRYPTPROTECT_LOCAL_MACHINE;

        if (!CryptProtectData(&inBlob, L"DualPack DEK", &entropyBlob, nullptr, nullptr, flags, &outBlob)) {
            clear();
            return Result::Fail("DPAPI CryptProtectData failed", static_cast<int>(GetLastError()));
        }
        envelope_.wrappedDek.assign(outBlob.pbData, outBlob.pbData + outBlob.cbData);
        SecureZeroMemory(outBlob.pbData, outBlob.cbData);
        LocalFree(outBlob.pbData);
        return Result::Ok();
    }

    if (mode == KeyProtectionMode::Passphrase) {
        if (passphrase.empty()) {
            clear();
            return Result::Fail("Passphrase mode requires a non-empty passphrase");
        }
        auto kek = CryptoEngine::pbkdf2Sha256(
            reinterpret_cast<const uint8_t*>(passphrase.data()), passphrase.size(),
            envelope_.buildSalt.data(), envelope_.buildSalt.size(),
            kPassphrasePbkdf2Iters, kAes256KeySize);
        if (!kek) {
            clear();
            return Result::Fail("Passphrase PBKDF2 failed: " + kek.error);
        }
        const uint8_t aad[] = "DualPack-PassphraseWrap-v1";
        auto wrapped = CryptoEngine::aes256GcmEncrypt(
            kek.value.data(), kek.value.size(),
            masterDek_.data(), masterDek_.size(),
            aad, sizeof(aad) - 1);
        kek.value.clear();
        if (!wrapped) {
            clear();
            return Result::Fail("Passphrase wrap failed: " + wrapped.error);
        }
        envelope_.wrapNonce = wrapped.value.nonce;
        envelope_.wrapTag = wrapped.value.tag;
        envelope_.wrappedDek = std::move(wrapped.value.ciphertext);
        return Result::Ok();
    }

    clear();
    return Result::Fail("Unsupported KeyProtectionMode");
}

Result KeyManager::unseal(const KeyEnvelope& envelope, const std::string& passphrase) {
    clear();
    envelope_ = envelope;

    if (envelope.mode == KeyProtectionMode::StandardEnvelope) {
        auto secret = reconstructStandardSecret(envelope);
        if (!secret) return Result::Fail(secret.error);

        auto kek = CryptoEngine::pbkdf2Sha256(
            secret.value.data(), secret.value.size(),
            envelope.buildSalt.data(), envelope.buildSalt.size(),
            kStandardPbkdf2Iters, kAes256KeySize);
        secret.value.clear();
        if (!kek) return Result::Fail(kek.error);

        const uint8_t aad[] = "DualPack-KeyWrap-v1";
        auto dek = CryptoEngine::aes256GcmDecrypt(
            kek.value.data(), kek.value.size(),
            envelope.wrappedDek.data(), envelope.wrappedDek.size(),
            envelope.wrapNonce, envelope.wrapTag,
            aad, sizeof(aad) - 1);
        kek.value.clear();
        if (!dek || dek.value.size() != kAes256KeySize) {
            return Result::Fail("Failed to unseal StandardEnvelope DEK");
        }
        masterDek_ = std::move(dek.value);
        return Result::Ok();
    }

    if (envelope.mode == KeyProtectionMode::DpapiUser || envelope.mode == KeyProtectionMode::DpapiMachine) {
        DATA_BLOB inBlob{};
        inBlob.pbData = const_cast<BYTE*>(envelope.wrappedDek.data());
        inBlob.cbData = static_cast<DWORD>(envelope.wrappedDek.size());
        DATA_BLOB entropyBlob{};
        entropyBlob.pbData = const_cast<BYTE*>(envelope.buildSalt.data());
        entropyBlob.cbData = static_cast<DWORD>(envelope.buildSalt.size());
        DATA_BLOB outBlob{};

        if (!CryptUnprotectData(&inBlob, nullptr, &entropyBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
            return Result::Fail("DPAPI CryptUnprotectData failed (wrong user/machine or corrupted key)", static_cast<int>(GetLastError()));
        }
        masterDek_.assign(outBlob.pbData, outBlob.cbData);
        SecureZeroMemory(outBlob.pbData, outBlob.cbData);
        LocalFree(outBlob.pbData);
        if (masterDek_.size() != kAes256KeySize) {
            clear();
            return Result::Fail("DPAPI unsealed DEK has invalid size");
        }
        return Result::Ok();
    }

    if (envelope.mode == KeyProtectionMode::Passphrase) {
        if (passphrase.empty()) {
            return Result::Fail("Passphrase required to unlock bundle");
        }
        auto kek = CryptoEngine::pbkdf2Sha256(
            reinterpret_cast<const uint8_t*>(passphrase.data()), passphrase.size(),
            envelope.buildSalt.data(), envelope.buildSalt.size(),
            kPassphrasePbkdf2Iters, kAes256KeySize);
        if (!kek) return Result::Fail(kek.error);

        const uint8_t aad[] = "DualPack-PassphraseWrap-v1";
        auto dek = CryptoEngine::aes256GcmDecrypt(
            kek.value.data(), kek.value.size(),
            envelope.wrappedDek.data(), envelope.wrappedDek.size(),
            envelope.wrapNonce, envelope.wrapTag,
            aad, sizeof(aad) - 1);
        kek.value.clear();
        if (!dek || dek.value.size() != kAes256KeySize) {
            return Result::Fail("Invalid passphrase or corrupted wrapped DEK");
        }
        masterDek_ = std::move(dek.value);
        return Result::Ok();
    }

    return Result::Fail("Unknown KeyProtectionMode");
}

Expected<SecureBuffer> KeyManager::derivePayloadKey(uint32_t payloadIndex) const {
    if (!hasMasterKey()) return Expected<SecureBuffer>::Fail("Master DEK is not loaded");
    std::string info = "DualPack-Payload-" + std::to_string(payloadIndex);
    return CryptoEngine::hkdfSha256(
        masterDek_.data(), masterDek_.size(),
        envelope_.buildSalt.data(), envelope_.buildSalt.size(),
        reinterpret_cast<const uint8_t*>(info.data()), info.size(),
        kAes256KeySize);
}

Expected<SecureBuffer> KeyManager::deriveManifestKey() const {
    if (!hasMasterKey()) return Expected<SecureBuffer>::Fail("Master DEK is not loaded");
    const char info[] = "DualPack-Manifest-v1";
    return CryptoEngine::hkdfSha256(
        masterDek_.data(), masterDek_.size(),
        envelope_.buildSalt.data(), envelope_.buildSalt.size(),
        reinterpret_cast<const uint8_t*>(info), sizeof(info) - 1,
        kAes256KeySize);
}

Expected<SecureBuffer> KeyManager::deriveVmKey() const {
    if (!hasMasterKey()) return Expected<SecureBuffer>::Fail("Master DEK is not loaded");
    const char info[] = "DualPack-VM-Bytecode-v1";
    return CryptoEngine::hkdfSha256(
        masterDek_.data(), masterDek_.size(),
        envelope_.buildSalt.data(), envelope_.buildSalt.size(),
        reinterpret_cast<const uint8_t*>(info), sizeof(info) - 1,
        kAes256KeySize);
}

} // namespace dp
