#pragma once

#include "core/Result.hpp"
#include "core/SecureBuffer.hpp"
#include "crypto/CryptoEngine.hpp"
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace dp {

enum class VmOpcode : uint8_t {
    Nop = 0x00,
    Halt = 0x01,
    LoadImm64 = 0x02, // dstReg, imm64
    Mov = 0x03,       // dstReg, srcReg
    Add = 0x04,       // dstReg, srcReg
    Sub = 0x05,       // dstReg, srcReg
    Mul = 0x06,       // dstReg, srcReg
    Xor = 0x07,       // dstReg, srcReg
    And = 0x08,       // dstReg, srcReg
    Or = 0x09,        // dstReg, srcReg
    Shl = 0x0A,       // dstReg, srcReg
    Shr = 0x0B,       // dstReg, srcReg
    Cmp = 0x0C,       // regA, regB -> sets ZF/SF
    Jmp = 0x0D,       // targetByteOffset (u32)
    Jz = 0x0E,        // targetByteOffset (u32)
    Jnz = 0x0F,       // targetByteOffset (u32)
    Call = 0x10,      // targetByteOffset (u32)
    Ret = 0x11,
    Push = 0x12,      // srcReg
    Pop = 0x13,       // dstReg
    Load64 = 0x14,    // dstReg, addrReg
    Store64 = 0x15,   // addrReg, srcReg
    Load8 = 0x16,     // dstReg, addrReg
    Store8 = 0x17,    // addrReg, srcReg
    Syscall = 0x18    // imm8 syscallId (reads R0..R3, writes R0)
};

struct VmHostContext {
    uint64_t payloadCount = 0;
    uint64_t launchMode = 0;        // 0 = A->B, 1 = B->A, 2 = Simultaneous
    uint64_t protectionFlags = 0;
    uint64_t manifestTag64 = 0;     // First 8 bytes of manifest SHA-256
    uint64_t codeSectionHash64 = 0; // First 8 bytes of .text section SHA-256 (0 if unbound)
    uint64_t rsrcSectionHash64 = 0; // First 8 bytes of .rsrc section SHA-256 (0 if unbound)
};

struct VmExecutionResult {
    bool ok = false;
    bool haltedCleanly = false;
    uint64_t cyclesExecuted = 0;
    std::array<uint64_t, 16> registers{};
    std::string exceptionMessage;
};

// Versioned Custom VM Container Format (.dpvm payload block)
struct VmContainer {
    static constexpr uint32_t kMagic = 0x4D565044; // "DPVM"
    static constexpr uint16_t kFormatVersion = 1;
    static constexpr uint16_t kInstructionSetVersion = 1;
    static constexpr uint32_t kFixedHeaderSize = 96;

    uint16_t formatVersion = kFormatVersion;
    uint16_t isaVersion = kInstructionSetVersion;
    uint32_t headerSize = kFixedHeaderSize;
    uint32_t payloadCount = 0;
    uint32_t flags = 0; // bit 0: bytecode encrypted with AES-256-GCM
    uint32_t instructionCount = 0;
    uint32_t maxCycles = 100000;
    uint32_t memoryLimitBytes = 65536;
    Sha256Digest plaintextHash{};
    std::array<uint8_t, kGcmNonceSize> nonce{};
    std::array<uint8_t, kGcmTagSize> tag{};
    std::vector<uint8_t> bytecodeBlob; // plaintext or ciphertext depending on flags & 1

    Result validateStructure(uint32_t expectedPayloadCount = 0) const;
    std::vector<uint8_t> serialize() const;
    static Expected<VmContainer> deserialize(const uint8_t* data, size_t size);
};

class VmAssembler {
public:
    void emitOp(VmOpcode op);
    void emitLoadImm64(uint8_t reg, uint64_t imm);
    void emitRegReg(VmOpcode op, uint8_t dst, uint8_t src);
    void emitJump(VmOpcode op, uint32_t byteOffset);
    void emitPushPop(VmOpcode op, uint8_t reg);
    void emitSyscall(uint8_t syscallId);

    size_t currentOffset() const noexcept { return code_.size(); }
    void patchJump32(size_t operandOffset, uint32_t targetOffset);
    const std::vector<uint8_t>& bytes() const noexcept { return code_; }
    uint32_t instructionCount() const noexcept { return count_; }

private:
    std::vector<uint8_t> code_;
    uint32_t count_ = 0;
};

class CustomVm {
public:
    static constexpr size_t kNumRegisters = 16;
    static constexpr size_t kStackCapacity = 256;
    static constexpr size_t kDefaultMemSize = 65536;

    explicit CustomVm(size_t memorySize = kDefaultMemSize, uint64_t maxCycles = 100000);

    VmExecutionResult execute(const uint8_t* bytecode, size_t size, const VmHostContext& ctx);

    // Builds and seals a VmContainer (optionally AES-256-GCM encrypted with vmKey).
    static Expected<VmContainer> buildContainer(
        const std::vector<uint8_t>& bytecode,
        uint32_t instructionCount,
        uint32_t payloadCount,
        const uint8_t* vmKey, size_t vmKeyLen);

    // Unseals and verifies a VmContainer's bytecode hash & GCM tag.
    static Expected<SecureBuffer> unsealContainer(
        const VmContainer& container,
        const uint8_t* vmKey, size_t vmKeyLen);

    // Compiles a real deterministic launch-policy & integrity verification program for a DualPack bundle.
    static std::pair<std::vector<uint8_t>, uint32_t> compileLaunchPolicyProgram(const VmHostContext& expected);

    // Returns the expected deterministic attestation token written to R3 when policy passes.
    static uint64_t expectedPolicyAttestation(const VmHostContext& expected);

private:
    size_t memSize_ = kDefaultMemSize;
    uint64_t maxCycles_ = 100000;
};

} // namespace dp
