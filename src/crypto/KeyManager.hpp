#pragma once

#include "core/Result.hpp"
#include "core/SecureBuffer.hpp"
#include "crypto/CryptoEngine.hpp"
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace dp {

enum class KeyProtectionMode : uint8_t {
    StandardEnvelope = 1, // Zero-config standalone EXE: per-build split ephemeral secret + PBKDF2-HMAC-SHA256 + AES-256-GCM wrap
    DpapiUser = 2,        // Windows DPAPI bound to current Windows user
    DpapiMachine = 3,     // Windows DPAPI bound to local machine
    Passphrase = 4        // Explicit user passphrase via PBKDF2-HMAC-SHA256 (100k iterations)
};

// Serialized key envelope stored inside the .dpvm container header.
// No plaintext DEK is ever persisted.
struct KeyEnvelope {
    KeyProtectionMode mode = KeyProtectionMode::StandardEnvelope;
    std::array<uint8_t, 32> buildSalt{};
    std::array<uint8_t, 12> wrapNonce{};
    std::array<uint8_t, 16> wrapTag{};
    std::vector<uint8_t> wrappedDek; // 32 bytes for GCM wrap, or variable for DPAPI blob

    // For StandardEnvelope: 4 masked shares of the per-build random ephemeral secret + 4 random masks.
    // Reconstructed at runtime without storing a single static key string.
    std::array<std::array<uint8_t, 32>, 4> secretShares{};
    std::array<std::array<uint8_t, 32>, 4> shareMasks{};

    std::vector<uint8_t> serialize() const;
    static Expected<KeyEnvelope> deserialize(const uint8_t* data, size_t size);
};

class KeyManager {
public:
    KeyManager() = default;
    ~KeyManager() { clear(); }

    KeyManager(const KeyManager&) = delete;
    KeyManager& operator=(const KeyManager&) = delete;

    // Generates a fresh per-build 256-bit DEK and seals it into a KeyEnvelope.
    Result generateAndSeal(KeyProtectionMode mode, const std::string& passphrase = "");

    // Unseals an existing KeyEnvelope back into memory.
    Result unseal(const KeyEnvelope& envelope, const std::string& passphrase = "");

    // Derives independent 256-bit subkeys via HKDF-SHA256.
    Expected<SecureBuffer> derivePayloadKey(uint32_t payloadIndex) const;
    Expected<SecureBuffer> deriveManifestKey() const;
    Expected<SecureBuffer> deriveVmKey() const;

    const KeyEnvelope& envelope() const noexcept { return envelope_; }
    bool hasMasterKey() const noexcept { return !masterDek_.empty(); }
    void clear() noexcept;

private:
    SecureBuffer masterDek_;
    KeyEnvelope envelope_;
};

} // namespace dp
